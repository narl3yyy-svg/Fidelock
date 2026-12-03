// Fidelock JavaScript core tests. Run: node tests/test_js.mjs
// Checks every primitive against official test vectors and against Node's OpenSSL,
// then runs the whole wallet (create, unlock, vault, send, move) against a simulated chain.

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const core = (m) => import(path.join(here, '..', 'web', 'js', 'core', m));
const V = JSON.parse(fs.readFileSync(path.join(here, 'vectors.json'), 'utf8'));

const B = await core('bytes.js');
const H = await core('hash.js');
const S = await core('secp256k1.js');
const E = await core('encoding.js');
const K = await core('bip32.js');
const N = await core('networks.js');
const C = await core('chacha.js');
const T = await core('tx.js');
const W = await core('walletfile.js');
const G = await core('engine.js');
const Q = await core('qr.js');
const PR = await core('price.js');
const PS = await core('psbt.js');
const NT = await core('notes.js');
const { bytesToHex: hx, hexToBytes: bx, randomBytes, utf8 } = B;

let passed = 0, failed = 0;
const results = [];
async function test(name, fn) {
  try { await fn(); passed++; results.push('  ok   ' + name); } catch (e) { failed++; results.push('  FAIL ' + name + ': ' + (e && e.stack || e)); }
}
function eq(a, b, msg = '') { if (a !== b) throw new Error(`${msg} expected ${b} got ${a}`); }
function ok(c, msg = '') { if (!c) throw new Error(msg || 'assertion failed'); }
async function throws(fn, re) {
  try { await fn(); } catch (e) { if (re && !re.test(e.message)) throw new Error('wrong error: ' + e.message); return; }
  throw new Error('expected an error');
}

// ---------- primitives ----------
await test('hashes match OpenSSL', () => {
  for (const len of [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 1000, 4097]) {
    const m = randomBytes(len);
    eq(hx(H.sha256(m)), crypto.createHash('sha256').update(m).digest('hex'), 'sha256');
    eq(hx(H.sha512(m)), crypto.createHash('sha512').update(m).digest('hex'), 'sha512');
    eq(hx(H.ripemd160(m)), crypto.createHash('ripemd160').update(m).digest('hex'), 'ripemd160');
    const k = randomBytes(len % 200);
    eq(hx(H.hmacSha256(k, m)), crypto.createHmac('sha256', k).update(m).digest('hex'), 'hmac256');
    eq(hx(H.hmacSha512(k, m)), crypto.createHmac('sha512', k).update(m).digest('hex'), 'hmac512');
  }
});
await test('PBKDF2-SHA512 matches OpenSSL', async () => {
  const pw = utf8('pässwörd'), salt = randomBytes(16);
  eq(hx(await H.pbkdf2Sha512(pw, salt, 1000, 32)), crypto.pbkdf2Sync(pw, salt, 1000, 32, 'sha512').toString('hex'));
});
await test('base64 round trip matches Node', () => {
  for (let n = 0; n < 70; n++) { const b = randomBytes(n); eq(B.toBase64(b), Buffer.from(b).toString('base64')); eq(hx(B.fromBase64(B.toBase64(b))), hx(b)); }
});
await test('RFC 6979 vector', () => {
  const s = S.ecdsaSign(H.sha256(utf8(V.rfc6979.message)), bx(V.rfc6979.priv));
  eq(s.r.toString(16), V.rfc6979.r); eq(s.s.toString(16), V.rfc6979.s);
});
await test('ECDSA agrees with OpenSSL', () => {
  for (let i = 0; i < 25; i++) {
    const priv = randomBytes(32), pub = S.getPublicKey(priv);
    const ec = crypto.createECDH('secp256k1'); ec.setPrivateKey(Buffer.from(priv));
    eq(ec.getPublicKey('hex', 'compressed'), hx(pub), 'pubkey');
    const msg = randomBytes(40);
    const der = S.signatureToDER(S.ecdsaSign(H.sha256(msg), priv));
    const [x, y] = S.decodePoint(pub);
    const jwk = { kty: 'EC', crv: 'secp256k1', x: Buffer.from(B.bigIntToBytes(x, 32)).toString('base64url'), y: Buffer.from(B.bigIntToBytes(y, 32)).toString('base64url') };
    ok(crypto.verify('sha256', msg, crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(der)), 'openssl verifies ours');
  }
});
await test('BIP32 and BIP84 vectors', () => {
  const m1 = K.fromSeed(bx(V.bip32.seed));
  eq(K.serialize(m1, 0x0488ade4, true), V.bip32.m);
  eq(K.serialize(K.derivePath(m1, "m/0'"), 0x0488b21e, false), V.bip32.m_0h_pub);
  const net = N.NETWORKS.mainnet, b = V.bip84;
  const root = K.fromSeed(bx(b.seed));
  eq(K.serialize(root, net.zprv, true), b.rootpriv); eq(K.serialize(root, net.zpub, false), b.rootpub);
  const acct = K.derivePath(root, "m/84'/0'/0'");
  eq(K.serialize(acct, net.zprv, true), b.acctpriv); eq(K.serialize(acct, net.zpub, false), b.acctpub);
  for (const [name, chain, idx] of [['receive0', 0, 0], ['receive1', 0, 1], ['change0', 1, 0]]) {
    const pubNode = K.deriveChild(K.deriveChild(K.neuter(acct), chain), idx);
    const privNode = K.deriveChild(K.deriveChild(acct, chain), idx);
    eq(hx(pubNode.publicKey), b[name][0]); eq(N.p2wpkhAddress(pubNode.publicKey, net), b[name][1]);
    eq(E.base58CheckEncode(new Uint8Array([0x80, ...privNode.privateKey, 1])), b[name][2]);
  }
});
await test('address parsing', () => {
  for (const [a, t] of V.addresses.valid) eq(N.addressToScript(a, N.NETWORKS.mainnet).type, t, a);
  for (const a of V.addresses.invalid) ok(!N.isValidAddress(a, N.NETWORKS.mainnet), 'should reject ' + a);
  ok(N.isValidAddress('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', N.NETWORKS.testnet));
});
await test('ChaCha20-Poly1305 matches OpenSSL; XChaCha vectors', () => {
  eq(hx(C.hchacha20(bx(V.hchacha20.key), bx(V.hchacha20.nonce))), V.hchacha20.out);
  const x = V.xchacha20poly1305;
  eq(hx(C.xchacha20poly1305Seal(bx(x.key), bx(x.nonce), bx(x.plaintext), bx(x.aad))), x.sealed);
  eq(hx(C.xchacha20poly1305Open(bx(x.key), bx(x.nonce), bx(x.sealed), bx(x.aad))), x.plaintext);
  for (const len of [0, 1, 16, 63, 64, 65, 300]) {
    const k = randomBytes(32), n = randomBytes(12), p = randomBytes(len), a = randomBytes(len % 9);
    const c = crypto.createCipheriv('chacha20-poly1305', k, n, { authTagLength: 16 }); c.setAAD(a);
    eq(hx(C.chacha20poly1305Seal(k, n, p, a)), Buffer.concat([c.update(p), c.final(), c.getAuthTag()]).toString('hex'));
    const sealed = C.chacha20poly1305Seal(k, n, p, a); sealed[sealed.length - 1] ^= 1;
    let threw = false; try { C.chacha20poly1305Open(k, n, sealed, a); } catch { threw = true; } ok(threw, 'tamper detected');
  }
});
await test('BIP143 sighash and signature', () => {
  const v = V.bip143;
  const tx = { version: 1, locktime: v.locktime,
    inputs: v.inputs.map(([txid, vout, sequence]) => ({ txid, vout, sequence })),
    outputs: v.outputs.map(([value, script]) => ({ value, script: bx(script) })) };
  eq(hx(T.serialize(tx, false)), v.unsigned, 'serialization');
  const pub = S.getPublicKey(bx(v.priv));
  eq(hx(pub), v.pub);
  eq(hx(T.p2wpkhScriptCode(pub)), v.scriptCode);
  const h = T.sighashSegwitV0(tx, 1, T.p2wpkhScriptCode(pub), v.value);
  eq(hx(h), v.sighash);
  eq(hx(S.signatureToDER(S.ecdsaSign(h, bx(v.priv)))), v.der);
});
// Whole and fractional rates, down to the 0.1 sat/vB network minimum.
const rateFor = (trial) => (trial % 3 === 0 ? [0.1, 0.5, 1.3, 2.7][trial % 4] : 1 + (trial % 30));
await test('public keys and SHA-512 match OpenSSL (fast table and 32-bit SHA-512)', () => {
  for (let i = 0; i < 300; i++) {
    const priv = randomBytes(32);
    if (!S.isValidPrivateKey(priv)) continue;
    const ecdh = crypto.createECDH('secp256k1');
    ecdh.setPrivateKey(Buffer.from(priv));
    eq(hx(S.getPublicKey(priv)), ecdh.getPublicKey('hex', 'compressed'), 'public key');
  }
  for (const n of [0, 1, 111, 112, 127, 128, 239, 240, 1000]) {
    const m = randomBytes(n);
    eq(hx(H.sha512(m)), crypto.createHash('sha512').update(m).digest('hex'), 'sha512 len ' + n);
  }
});
await test('coin selection and signing', () => {
  for (let trial = 0; trial < 40; trial++) {
    const keys = [...Array(1 + (trial % 6))].map(() => randomBytes(32));
    const utxos = keys.map((k, i) => ({ txid: hx(randomBytes(32)), vout: i, value: 1000 + Math.floor(Math.random() * 400000), confirmed: true, pubkey: S.getPublicKey(k), path: [0, i] }));
    const total = utxos.reduce((s, u) => s + u.value, 0);
    const recipient = { script: N.p2wpkhScript(S.getPublicKey(randomBytes(32))), type: 'p2wpkh', value: Math.max(294, Math.floor(total * Math.random() * 0.9)) };
    const sendMax = trial % 5 === 0;
    let built;
    try { built = T.buildTransaction({ utxos, recipient, feeRate: rateFor(trial), changeScript: N.p2wpkhScript(S.getPublicKey(randomBytes(32))), sendMax }); } catch (e) { ok(/Not enough|too small/.test(e.message), e.message); continue; }
    const signed = T.signTransaction(built.tx, (inp) => keys[inp.path[1]].slice());
    const inT = built.tx.inputs.reduce((s, i) => s + i.value, 0), outT = built.tx.outputs.reduce((s, o) => s + o.value, 0);
    eq(inT - outT, built.fee, 'fee balance');
    ok(signed.vsize <= built.vsize, 'estimate is an upper bound');
    ok(built.fee >= Math.ceil(signed.vsize * rateFor(trial) - 1e-9), 'fee rate met');
    if (!sendMax) eq(built.tx.outputs[0].value, recipient.value, 'amount');
    for (const o of built.tx.outputs) ok(o.value >= 294, 'no dust outputs');
  }
});
await test('USD formatting', () => {
  eq(PR.formatUsd(4000, 59930), '$2.40'); eq(PR.formatUsd(10, 59930), '<$0.01'); eq(PR.formatUsd(0, 59930), '$0.00');
  eq(PR.formatUsd(100000000, 59930.5), '$59,930.50'); eq(PR.formatUsd(-150000000, 60000), '-$90,000.00');
  ok(PR.saneUsd(60000) && !PR.saneUsd(0) && !PR.saneUsd(NaN) && !PR.saneUsd(1e9));
});
await test('fee rates follow mempool.space', async () => {
  const ES = await core('esplora.js');
  eq(ES.roundFeeRate(0.05), 0.1); eq(ES.roundFeeRate(0.1), 0.1); eq(ES.roundFeeRate(0.5), 0.5); eq(ES.roundFeeRate(1.04), 1); eq(ES.roundFeeRate(0.125), 0.1); eq(ES.roundFeeRate(0.16), 0.2);
  eq(ES.roundFeeRate(3), 3); eq(ES.roundFeeRate(5000), 1000);
  const fake = (answers) => { const e = new ES.Esplora(['http://x']); e.getJSON = async (p) => { if (!(p in answers)) throw new Error('404'); return answers[p]; }; return e; };
  let r = await fake({ '/v1/fees/precise': { fastestFee: 1, halfHourFee: 0.5, hourFee: 0.125, economyFee: 0.125, minimumFee: 0.1 } }).feeRates();
  eq(JSON.stringify(r), JSON.stringify({ fast: 1, normal: 0.5, slow: 0.1 }));
  r = await fake({ '/v1/fees/recommended': { fastestFee: 2, halfHourFee: 3, hourFee: 4 } }).feeRates();
  eq(JSON.stringify(r), JSON.stringify({ fast: 2, normal: 2, slow: 2 }), 'never slower costs more');
  r = await fake({ '/fee-estimates': { 1: 8.4, 3: 4.02, 6: 0.7 } }).feeRates();
  eq(JSON.stringify(r), JSON.stringify({ fast: 8.4, normal: 4, slow: 0.7 }), 'block-target fallback');
  await throws(() => T.buildTransaction({ utxos: [], recipient: { script: new Uint8Array(22), value: 1000 }, feeRate: 0.05, changeScript: new Uint8Array(22) }), /between 0.1/);
});
await test('QR code structure', () => {
  const caps = { 1: 14, 2: 26, 5: 84, 10: 213, 15: 412, 20: 666, 25: 997, 40: 2331 };
  for (const [v, c] of Object.entries(caps)) eq(Q.byteCapacity(+v), c, 'capacity v' + v);
  const mul = (x, y) => { let z = 0; for (let i = 7; i >= 0; i--) { z = (z << 1) ^ ((z >>> 7) * 0x11d); z ^= ((y >>> i) & 1) * x; } return z & 255; };
  const data = [...Array(30)].map(() => Math.floor(Math.random() * 256));
  const cw = data.concat(Q.rsRemainder(data, Q.rsDivisor(22)));
  let a = 1;
  for (let i = 0; i < 22; i++) { let s = 0; for (const c of cw) s = mul(s, a) ^ c; eq(s, 0, 'RS root'); a = mul(a, 2); }
  // Format strings for level M, masks 0-7, from the table in ISO/IEC 18004 Annex C.
  const table = ['101010000010010', '101000100100101', '101111001111100', '101101101001011', '100010111111001', '100000011001110', '100111110010111', '100101010100000'];
  table.forEach((bits, m) => eq(Q.formatBits(m).toString(2).padStart(15, '0'), bits, 'format M' + m));
  eq(Q.versionBits(7).toString(2).padStart(18, '0'), '000111110010010100', 'version 7 info');
  eq(Q.versionBits(40).toString(2).padStart(18, '0'), '101000110001101001', 'version 40 info');
  const q = Q.encodeQR('bitcoin:bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  eq(q.size, q.version * 4 + 17);
  // The second copy of the format string sits under the top-right finder.
  const fb = Q.formatBits(q.mask);
  for (let i = 0; i < 8; i++) eq(q.modules[8][q.size - 1 - i], ((fb >>> i) & 1) === 1, 'format bit ' + i);
  eq(q.modules[q.size - 8][8], true, 'dark module');
});

// ---------- wallet file ----------
const KDF_FAST = 100000;
let wallet, keyfile;
await test('create and unlock a wallet', async () => {
  keyfile = W.makeKeyfile();
  wallet = await W.createWallet({ network: 'signet', password: 'live password 1', vaultPassword: 'vault password 2', keyfile: keyfile.material, iterations: KDF_FAST });
  const text = W.serializeWalletFile(wallet);
  const parsed = W.parseWalletFile(text);
  const live = await W.unlockLive(parsed, 'live password 1');
  eq(live.net.name, 'signet');
  await throws(() => W.unlockLive(parsed, 'wrong password!!'), /Wrong password/);
  const seed = await W.unlockVault(parsed, live, 'vault password 2', keyfile.material);
  eq(seed.length, 32);
  await throws(() => W.unlockVault(parsed, live, 'wrong vault pw!', keyfile.material), /Wrong password for the vault/);
  await throws(() => W.unlockVault(parsed, live, 'vault password 2', W.makeKeyfile().material), /not the key file/);
  await throws(() => W.unlockVault(parsed, live, 'live password 1', keyfile.material), /Wrong password for the vault/);
});
await test('key file survives line-ending changes; other files work as key files', () => {
  const crlf = keyfile.text.replace(/\n/g, '\r\n');
  eq(hx(W.keyfileMaterial(utf8(crlf))), hx(keyfile.material));
  const ssh = utf8('-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n');
  eq(W.keyfileMaterial(ssh).length, 32);
  let threw = false; try { W.keyfileMaterial(utf8('short')); } catch { threw = true; } ok(threw, 'tiny file rejected');
});
await test('public keys are refused as new key files', () => {
  const pubs = ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPwTVgtylF4zN0hInZLKozqTw6+UeqkEVvzKnmDJnslp me@pc\n',
    'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@host with enough length to pass\n',
    '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n'];
  for (const p of pubs) { let threw = false; try { W.newKeyfileMaterial(utf8(p)); } catch (e) { threw = /public key/.test(e.message); } ok(threw, 'refused: ' + p.slice(0, 20)); }
  let threw = false; try { W.newKeyfileMaterial(randomBytes(64), 'id_ed25519.pub'); } catch { threw = true; } ok(threw, '.pub name refused');
  const priv = utf8('-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n');
  eq(hx(W.newKeyfileMaterial(priv, 'id_ed25519')), hx(W.keyfileMaterial(priv)), 'private key accepted');
  eq(hx(W.newKeyfileMaterial(utf8(keyfile.text), 'fidelock-vault.fidekey')), hx(keyfile.material), 'fidekey accepted');
  eq(B.formatBtc(294), '0.00000294 BTC'); eq(B.formatBtc(2100000000000000), '21000000.00000000 BTC'); eq(B.formatBtc(-150000000), '-1.50000000 BTC');
});
await test('tampered wallet files are rejected', async () => {
  const t = JSON.parse(W.serializeWalletFile(wallet));
  t.network = 'mainnet'; // changes the authenticated data
  await throws(() => W.unlockLive(t, 'live password 1'), /Wrong password/);
  const t2 = JSON.parse(W.serializeWalletFile(wallet));
  const d = B.fromBase64(t2.live.data); d[5] ^= 1; t2.live.data = B.toBase64(d);
  await throws(() => W.unlockLive(t2, 'live password 1'), /Wrong password/);
  await throws(() => W.parseWalletFile('{"format":"other"}'), /not a Fidelock/);
});
// ---------- engine against a simulated chain ----------
class FakeChain {
  constructor() { this.addrs = new Map(); this.txmap = new Map(); this.broadcasts = []; }
  fund(address, value, confirmed = true) {
    const txid = hx(randomBytes(32));
    const tx = { txid, fee: 200, status: { confirmed, block_time: 1700000000 }, vin: [{ prevout: { scriptpubkey_address: 'external', value: value + 200 } }], vout: [{ scriptpubkey_address: address, value }] };
    this.txmap.set(txid, tx);
    this._entry(address).utxos.push({ txid, vout: 0, value, status: { confirmed } });
    this._entry(address).txids.add(txid);
    return txid;
  }
  _entry(a) { if (!this.addrs.has(a)) this.addrs.set(a, { utxos: [], txids: new Set() }); return this.addrs.get(a); }
  async address(a) {
    const e = this.addrs.get(a);
    const conf = e ? e.utxos.filter((u) => u.status.confirmed).reduce((s, u) => s + u.value, 0) : 0;
    const pend = e ? e.utxos.filter((u) => !u.status.confirmed).reduce((s, u) => s + u.value, 0) : 0;
    const n = e ? e.txids.size : 0;
    return { chain_stats: { tx_count: n, funded_txo_sum: conf, spent_txo_sum: 0 }, mempool_stats: { tx_count: 0, funded_txo_sum: pend, spent_txo_sum: 0 } };
  }
  async utxos(a) { return (this.addrs.get(a) || { utxos: [] }).utxos; }
  async txs(a) { const e = this.addrs.get(a); return e ? [...e.txids].map((t) => this.txmap.get(t)) : []; }
  async tipHeight() { return 250000; }
  async feeRates() { return { fast: 5, normal: 3, slow: 1 }; }
  async broadcast(hex, txid) { this.broadcasts.push({ hex, txid }); return txid; }
  // Puts one of our signed payments in the fake mempool, the way a server reports it.
  // A replacement removes the payment it replaces.
  pend(signed, plan, hrp = 'tb') {
    const addrOf = (script) => E.encodeSegwit(hrp, 0, script.slice(2));
    if (plan.replaces) {
      this.txmap.delete(plan.replaces);
      for (const e of this.addrs.values()) { e.txids.delete(plan.replaces); e.utxos = e.utxos.filter((u) => u.txid !== plan.replaces); }
    }
    for (const i of plan.tx.inputs) {
      const e = this._entry(addrOf(N.p2wpkhScript(i.pubkey)));
      e.utxos = e.utxos.filter((u) => !(u.txid === i.txid && u.vout === i.vout));
    }
    const tx = { txid: signed.txid, fee: plan.fee, weight: signed.vsize * 4, status: { confirmed: false },
      vin: plan.tx.inputs.map((i) => ({ txid: i.txid, vout: i.vout, sequence: i.sequence, prevout: { scriptpubkey_address: addrOf(N.p2wpkhScript(i.pubkey)), value: i.value } })),
      vout: plan.tx.outputs.map((o) => ({ scriptpubkey: hx(o.script), scriptpubkey_address: addrOf(o.script), value: o.value })) };
    this.txmap.set(tx.txid, tx);
    for (const a of new Set([...tx.vin.map((v) => v.prevout.scriptpubkey_address), ...tx.vout.map((v) => v.scriptpubkey_address)])) this._entry(a).txids.add(tx.txid);
    tx.vout.forEach((o, n) => this._entry(o.scriptpubkey_address).utxos.push({ txid: tx.txid, vout: n, value: o.value, status: { confirmed: false } }));
    return tx.txid;
  }
}

await test('engine: sync, move to vault, vault to live, send out', async () => {
  const live = await W.unlockLive(wallet, 'live password 1');
  const chain = new FakeChain();
  const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: chain });
  // first addresses before any funds
  const liveAddr0 = eng.live.key(0, 0).address, vaultAddr0 = eng.vault.key(0, 0).address;
  ok(liveAddr0.startsWith('tb1q') && vaultAddr0.startsWith('tb1q') && liveAddr0 !== vaultAddr0);
  chain.fund(liveAddr0, 150000);
  chain.fund(eng.live.key(0, 15).address, 7000); // inside the gap window, found by look-ahead
  chain.fund(vaultAddr0, 900000);
  await eng.sync();
  eq(eng.live.confirmed, 157000, 'live balance');
  eq(eng.vault.confirmed, 900000, 'vault balance');
  eq(eng.live.receiveAddress(), eng.live.key(0, 16).address, 'next receive address');
  eq(eng.history.length, 3);

  // Live -> vault
  const p1 = await eng.plan({ from: 'live', to: 'vault', amount: 100000, feeRate: 3 });
  eq(p1.recipient.address, eng.vault.key(0, 1).address, 'moves go to a fresh vault address');
  eq(p1.tx.locktime, 250000, 'anti fee sniping locktime');
  const s1 = eng.signLive(p1);
  await eng.broadcast(s1);
  eq(chain.broadcasts.length, 1);

  // Vault -> live needs the vault password and key file
  const p2 = await eng.plan({ from: 'vault', to: 'live', amount: 300000, feeRate: 3 });
  let threw = false; try { eng.signLive(p2); } catch { threw = true; } ok(threw, 'live key cannot sign vault spend');
  await throws(() => eng.signVault(p2, wallet, live, 'nope nope nope', keyfile.material), /Wrong password for the vault/);
  await throws(() => eng.signVault(p2, wallet, live, 'vault password 2', W.makeKeyfile().material), /not the key file/);
  const s2 = await eng.signVault(p2, wallet, live, 'vault password 2', keyfile.material);
  ok(s2.hex.length > 100);

  // Send all live coins to an outside address
  const p3 = await eng.plan({ from: 'live', to: 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', amount: 0, sendMax: true, feeRate: 2 });
  eq(p3.tx.outputs.length, 1);
  eq(p3.amount + p3.fee, 157000, 'max sends everything minus fee');
  eng.signLive(p3);

  // Unconfirmed coins from others are not spent; insufficient funds are refused
  await throws(() => eng.plan({ from: 'live', to: 'vault', amount: 10_000_000, feeRate: 2 }), /Not enough/);
  await throws(() => eng.plan({ from: 'live', to: 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', amount: 1000, feeRate: 2 }), /different network/);
  eng.lock();
  threw = false; try { eng.signLive(p1); } catch { threw = true; } ok(threw, 'locked wallet cannot sign');
});

await test('replacement fee rules', async () => {
  const pub = () => S.getPublicKey(randomBytes(32));
  const coin = (v, confirmed = true) => ({ txid: hx(randomBytes(32)), vout: 0, value: v, confirmed, pubkey: pub(), path: [0, 0] });
  const ext = { script: N.p2wpkhScript(pub()), value: 50000, mine: null };
  const changeScript = N.p2wpkhScript(pub());
  // Everything was sent (no change) and there are no other coins: only cancel works.
  const ins = [coin(60000)];
  await throws(() => T.buildReplacement({ inputs: ins, outputs: [{ ...ext, value: 59000 }], oldFee: 1000, oldVsize: 110, feeRate: 20, changeScript }), /cancel the payment instead/);
  const c = T.buildReplacement({ inputs: ins, outputs: [{ ...ext, value: 59000 }], oldFee: 1000, oldVsize: 110, feeRate: 20, changeScript, cancel: true });
  eq(c.tx.outputs.length, 1); eq(hx(c.tx.outputs[0].script), hx(changeScript)); ok(c.fee >= 1000 + c.vsize && c.fee >= c.vsize * 20);
  // With another coin it is added, with new change; the payment is unchanged.
  const r = T.buildReplacement({ inputs: ins, outputs: [{ ...ext, value: 59000 }], oldFee: 1000, oldVsize: 110, feeRate: 20, changeScript, extraUtxos: [coin(30000)] });
  eq(r.tx.inputs.length, 2); eq(r.tx.outputs.length, 2); eq(r.tx.outputs[0].value, 59000); ok(r.fee >= 1000 + r.vsize);
  // Change that would fall below the minimum goes into the fee.
  const keep = T.buildReplacement({ inputs: [coin(52000)], outputs: [ext, { script: changeScript, value: 1000, mine: 'same' }], oldFee: 1000, oldVsize: 141, feeRate: 10, changeScript });
  eq(keep.tx.outputs.length, 2); eq(keep.fee, 1410); eq(keep.tx.outputs[1].value, 590);
  const drop = T.buildReplacement({ inputs: [coin(52000)], outputs: [ext, { script: changeScript, value: 1000, mine: 'same' }], oldFee: 1000, oldVsize: 141, feeRate: 11, changeScript });
  eq(drop.tx.outputs.length, 1); eq(drop.fee, 2000); eq(drop.tx.outputs[0].value, 50000);
  // Even a low chosen rate pays the old fee plus 1 sat/vB, at a higher rate than before.
  const low = T.buildReplacement({ inputs: [coin(52000)], outputs: [ext, { script: changeScript, value: 1000, mine: 'same' }], oldFee: 1000, oldVsize: 141, feeRate: 0.1, changeScript });
  eq(low.fee, 1141); ok(low.fee / low.vsize > 1000 / 141);
  eq(ext.value, 50000, 'inputs to the builder are not changed');
  ok(low.tx.inputs.every((i) => i.sequence === T.SEQUENCE_RBF));
});

await test('engine: speed up and cancel pending payments', async () => {
  const live = await W.unlockLive(wallet, 'live password 1');
  const chain = new FakeChain();
  const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: chain });
  const OUT = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';
  const outScript = hx(N.addressToScript(OUT, live.net).script);
  chain.fund(eng.live.key(0, 0).address, 150000);
  chain.fund(eng.live.key(0, 1).address, 40000);
  chain.fund(eng.vault.key(0, 0).address, 900000);
  await eng.sync();
  const send = async (plan, signed) => { chain.pend(signed, plan); await eng.sync(); return signed.txid; };
  const find = (id) => eng.history.find((t) => t.txid === id);

  const p = await eng.plan({ from: 'live', to: OUT, amount: 50000, feeRate: 0.1 });
  const id = await send(p, eng.signLive(p));
  eq(find(id).kind, 'sent'); eq(eng.replaceable(find(id)).from, 'live');

  // Speed up: the same payment with a higher fee taken from the change.
  const up = await eng.planReplacement({ txid: id, feeRate: 5 });
  eq(up.tx.outputs.find((o) => hx(o.script) === outScript).value, 50000, 'recipient gets the same amount');
  ok(p.tx.inputs.every((i) => up.tx.inputs.some((j) => j.txid === i.txid && j.vout === i.vout)), 'spends the same coins');
  ok(up.fee >= p.fee + up.vsize && up.fee >= Math.ceil(up.vsize * 5), 'pays enough more');
  eq(up.amount, 50000); eq(up.to, OUT); eq(up.oldFee, p.fee); eq(up.replaces, id);
  const sUp = eng.signLive(up);
  ok(sUp.vsize <= up.vsize);

  // Cancel: all of the coins back to a fresh change address.
  const cancel = await eng.planReplacement({ txid: id, feeRate: 1, cancel: true });
  eq(cancel.tx.outputs.length, 1); eq(hx(cancel.tx.outputs[0].script), hx(eng.live.changeKey().script));
  eq(cancel.amount + cancel.fee, p.tx.inputs.reduce((s, i) => s + i.value, 0)); ok(cancel.fee >= p.fee + cancel.vsize);
  eq(cancel.to, 'live');

  // Once broadcast, the speed-up replaces the original and can be sped up again.
  const id2 = await send(up, sUp);
  ok(!find(id), 'original replaced');
  ok((await eng.planReplacement({ txid: id2, feeRate: 5 })).fee >= up.fee + up.vsize);

  // A newer payment that spends its change blocks it.
  const p3 = await eng.plan({ from: 'live', to: OUT, amount: 60000, feeRate: 1 });
  ok(p3.tx.inputs.some((i) => i.txid === id2), 'spends the pending change');
  const id3 = await send(p3, eng.signLive(p3));
  await throws(() => eng.planReplacement({ txid: id2, feeRate: 9 }), /newer payment/);
  ok(eng.replaceable(find(id3)).ok);

  // Received and confirmed payments cannot be changed.
  const rid = chain.fund(eng.live.key(0, 2).address, 5000, false);
  await eng.sync();
  ok(/Only the sender/.test(eng.replaceable(find(rid)).why));
  ok(/already confirmed/.test(eng.replaceable(eng.history.find((t) => t.confirmed)).why));
  await throws(() => eng.planReplacement({ txid: 'ab'.repeat(32), feeRate: 2 }), /not found/);

  // Moves between your accounts can be sped up (with the vault key file), not cancelled.
  const pm = await eng.plan({ from: 'vault', to: 'live', amount: 300000, feeRate: 0.5 });
  const idm = await send(pm, await eng.signVault(pm, wallet, live, 'vault password 2', keyfile.material));
  eq(find(idm).kind, 'to-live');
  const upm = await eng.planReplacement({ txid: idm, feeRate: 4 });
  eq(upm.from, 'vault'); eq(upm.to, 'live'); eq(upm.amount, 300000);
  await throws(() => eng.planReplacement({ txid: idm, feeRate: 4, cancel: true }), /Speed it up instead/);
  let threw = false; try { eng.signLive(upm); } catch { threw = true; } ok(threw, 'vault replacement needs the vault');
  await eng.signVault(upm, wallet, live, 'vault password 2', keyfile.material);
});

const canon = (p) => JSON.stringify(p, (k, v) => (v instanceof Uint8Array ? hx(v) : v));
await test('payment files: BIP174 test vectors', () => {
  const PV = JSON.parse(fs.readFileSync(path.join(here, 'psbt_vectors.json'), 'utf8'));
  let n = 0;
  for (const c of PV.cases) {
    let p = null;
    try { p = PS.decodePsbt(bx(c.hex)); } catch (e) { if (c.valid) ok(/no inputs/.test(e.message), c.case + ': ' + e.message); continue; }
    ok(c.valid, 'should be rejected: ' + c.case);
    const again = PS.encodePsbt(p);
    eq(again.length, c.hex.length / 2, c.case);
    eq(canon(PS.decodePsbt(again)), canon(p), 'nothing lost: ' + c.case);
    n++;
  }
  eq(n, 12, 'valid vectors read');
  // base64 text works too
  eq(canon(PS.decodePsbt(new TextEncoder().encode(B.toBase64(bx(PV.cases[20].hex))))), canon(PS.decodePsbt(bx(PV.cases[20].hex))));
});

await test('engine: quick first scan, then full scan', async () => {
  const live = await W.unlockLive(wallet, 'live password 1');
  const chain = new FakeChain();
  let calls = 0;
  const address = chain.address.bind(chain);
  chain.address = (a) => { calls++; return address(a); };
  const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: chain });
  chain.fund(eng.live.key(0, 0).address, 5000);
  chain.fund(eng.live.key(0, 12).address, 7000); // beyond the quick look-ahead
  await eng.sync(false, true);
  eq(eng.live.confirmed, 5000, 'quick pass sees the first coins');
  const quickCalls = calls; calls = 0;
  await eng.sync(true, false, true);
  eq(eng.live.confirmed, 12000, 'full pass finds the rest');
  const reusedCalls = calls; calls = 0;
  await eng.sync(true);
  ok(reusedCalls < calls, `the follow-up full scan reuses fresh answers (${reusedCalls} vs ${calls} requests)`);
  ok(quickCalls < calls, 'the quick pass asks less');
  chain.fund(eng.live.key(0, 1).address, 1000);
  await eng.sync(false);
  eq(eng.live.confirmed, 13000, 'an ordinary refresh never reuses old answers');
});

// A small history covering every kind of payment (also used for the Python CSV cross-check).
const T1 = 'a1'.repeat(32), T2 = 'b2'.repeat(32), T3 = 'c3'.repeat(32), T4 = 'd4'.repeat(32), T5 = 'e5'.repeat(32);
const SAMPLE_HISTORY = [
  { txid: T1, kind: 'received', live: 150000, vault: 0, external: 0, fee: 141, confirmed: true, time: 1796000000 },
  { txid: T2, kind: 'sent', live: -50141, vault: 0, external: 50000, fee: 141, confirmed: true, time: 1796003600 },
  { txid: T3, kind: 'to-vault', live: -40110, vault: 40000, external: 0, fee: 110, confirmed: true, time: 1796007200 },
  { txid: T4, kind: 'to-live', live: 10000, vault: -10200, external: 0, fee: 200, confirmed: false, time: 1796010800 },
  { txid: T5, kind: 'self', live: -300, vault: 0, external: 0, fee: 300, confirmed: false, time: 1796010900 },
];
const SAMPLE_NOTES = { [T1]: 'salary, "December"', [T2]: '=HYPERLINK("x") rent' };

await test('notes: sealed, private to the wallet, cleaned', () => {
  const seed = randomBytes(32);
  const box = NT.sealNotes({ [T1]: 'rent' }, seed, 'wallet-a');
  ok(!JSON.stringify(box).includes('rent'), 'not readable in the settings');
  eq(NT.openNotes(box, seed, 'wallet-a')[T1], 'rent');
  eq(Object.keys(NT.openNotes(box, seed, 'wallet-b')).length, 0, 'another wallet id cannot open them');
  eq(Object.keys(NT.openNotes(box, randomBytes(32), 'wallet-a')).length, 0, 'another wallet cannot open them');
  eq(Object.keys(NT.openNotes(null, seed, 'wallet-a')).length, 0);
  eq(NT.cleanNote('  two\nlines\tand  spaces  '), 'two lines and spaces');
  eq(NT.cleanNote('x'.repeat(500)).length, NT.MAX_NOTE);
});

await test('history export (CSV)', () => {
  eq(NT.btcText(0), '0.00000000'); eq(NT.btcText(-50141), '-0.00050141'); eq(NT.btcText(2100000000000000), '21000000.00000000');
  const lines = NT.historyCsv(SAMPLE_HISTORY, SAMPLE_NOTES).trim().split('\r\n');
  eq(lines.length, 6);
  eq(lines[0], '"Date (UTC)","Status","Type","Account","Amount (BTC)","Fee (BTC)","Change in wallet (BTC)","Transaction ID","Note"');
  eq(lines[1], `"2026-11-30 00:53:20","Confirmed","Received","Live","0.00150000","","0.00150000","${T1}","salary, ""December"""`);
  eq(lines[2], `"2026-11-30 01:53:20","Confirmed","Sent","Live","-0.00050000","0.00000141","-0.00050141","${T2}","'=HYPERLINK(""x"") rent"`);
  ok(lines[3].includes('"Moved to cold vault","Live → Cold vault","0.00040000","0.00000110","-0.00000110"'), lines[3]);
  ok(lines[4].includes('"Pending","Moved to live wallet","Cold vault → Live","0.00010000","0.00000200","-0.00000200"'), lines[4]);
  ok(lines[5].includes('"Cancelled (returned)","Live","0.00000000","0.00000300","-0.00000300"'), lines[5]);
});

await test('engine: long histories are fetched in pages', async () => {
  const live = await W.unlockLive(wallet, 'live password 1');
  const chain = new FakeChain();
  const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: chain });
  const a = eng.live.key(0, 0).address;
  for (let i = 0; i < 60; i++) chain.fund(a, 1000 + i);
  // the server sends 25 at a time, newest first
  const all = () => [...chain._entry(a).txids].reverse().map((t) => chain.txmap.get(t));
  chain.txs = async (addr) => (addr === a ? all().slice(0, 25) : []);
  chain.txsChain = async (addr, last) => { const l = all(); const i = l.findIndex((t) => t.txid === last); return l.slice(i + 1, i + 26); };
  await eng.sync();
  eq(eng.history.length, 60, 'every transaction, not just the newest 25');
});

// A funded engine for the offline-signing tests, plus a second engine from the same
// wallet file with no blockchain access, standing in for the offline computer.
async function offlinePair() {
  const live = await W.unlockLive(wallet, 'live password 1');
  const chain = new FakeChain();
  const online = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: chain });
  chain.fund(online.vault.key(0, 0).address, 400000);
  chain.fund(online.vault.key(0, 3).address, 90000);
  chain.fund(online.live.key(0, 0).address, 50000);
  await online.sync();
  const offline = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: null });
  return { live, chain, online, offline };
}
const OUTSIDE = 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx';

await test('offline signing: vault payment round trip', async () => {
  const { live, online, offline } = await offlinePair();
  const plan = await online.plan({ from: 'vault', to: OUTSIDE, amount: 420000, feeRate: 2 });
  const file = PS.encodePsbt(online.exportPsbt(plan));
  // offline computer: read, describe, sign
  const p = PS.decodePsbt(file);
  const info = offline.inspectPsbt(p);
  eq(info.from, 'vault'); eq(info.to, OUTSIDE); eq(info.amount, 420000); eq(info.fee, plan.fee); eq(info.signed, false);
  eq(info.outputs.filter((o) => o.mine === 'vault').length, 1, 'change recognised as the vault');
  await throws(() => offline.signPsbt(p, wallet, live, 'vault password 2', W.makeKeyfile().material), /not the key file/);
  const { psbt: signedPsbt, txid } = await offline.signPsbt(p, wallet, live, 'vault password 2', keyfile.material);
  const signedFile = PS.encodePsbt(signedPsbt);
  // online computer: check and send; identical to signing on the online computer
  const done = online.checkSignedPsbt(PS.decodePsbt(signedFile));
  const direct = await online.signVault(plan, wallet, live, 'vault password 2', keyfile.material);
  eq(done.hex, direct.hex, 'same transaction as signing online'); eq(done.txid, direct.txid); eq(txid, direct.txid);
  eq(PS.psbtTxid(p), direct.txid, 'id known before signing');
  await throws(() => offline.signPsbt(PS.decodePsbt(signedFile), wallet, live, 'vault password 2', keyfile.material), /already signed/);
  await throws(() => online.checkSignedPsbt(PS.decodePsbt(file)), /not signed yet/);
});

await test('offline signing: moves, speed-ups and changed files', async () => {
  const { live, online, offline, chain: pairChain } = await offlinePair();
  // vault -> live: the destination is recognised as the live wallet
  const move = await online.plan({ from: 'vault', to: 'live', amount: 100000, feeRate: 1 });
  const info = offline.inspectPsbt(PS.decodePsbt(PS.encodePsbt(online.exportPsbt(move))));
  eq(info.to, 'live'); eq(info.amount, 100000);
  // a pending vault move can be sped up through a payment file as well
  const sMove = await online.signVault(move, wallet, live, 'vault password 2', keyfile.material);
  pairChain.pend(sMove, move);
  await online.sync();
  const up = await online.planReplacement({ txid: sMove.txid, feeRate: 6 });
  const upFile = PS.decodePsbt(PS.encodePsbt(online.exportPsbt(up)));
  const upInfo = offline.inspectPsbt(upFile);
  eq(upInfo.to, 'live'); eq(upInfo.amount, 100000); eq(upInfo.fee, up.fee);
  const { psbt: upSigned } = await offline.signPsbt(upFile, wallet, live, 'vault password 2', keyfile.material);
  eq(online.checkSignedPsbt(PS.decodePsbt(PS.encodePsbt(upSigned))).hex, (await online.signVault(up, wallet, live, 'vault password 2', keyfile.material)).hex);
  // a changed amount breaks the signature
  const plan = await online.plan({ from: 'vault', to: OUTSIDE, amount: 50000, feeRate: 1 });
  const { psbt: signedPsbt } = await offline.signPsbt(PS.decodePsbt(PS.encodePsbt(online.exportPsbt(plan))), wallet, live, 'vault password 2', keyfile.material);
  const forged = PS.decodePsbt(PS.encodePsbt(signedPsbt));
  forged.tx.outputs[0].value -= 1000;
  await throws(() => online.checkSignedPsbt(forged), /not valid/);
  // a false claim that an output comes back to this wallet is caught before signing
  const liar = online.exportPsbt(plan);
  const change = liar.outputs.findIndex((o) => o.derivations.length);
  const other = liar.outputs.findIndex((o) => !o.derivations.length);
  liar.outputs[other].derivations = [{ ...liar.outputs[change].derivations[0] }];
  await throws(() => offline.inspectPsbt(PS.decodePsbt(PS.encodePsbt(liar))), /does not/);
  // another wallet cannot sign it
  const kf2 = W.makeKeyfile();
  const w2 = await W.createWallet({ network: 'signet', password: 'other password 1', vaultPassword: 'other password 1', keyfile: kf2.material, iterations: KDF_FAST });
  const l2 = await W.unlockLive(w2, 'other password 1');
  const stranger = new G.Engine({ net: l2.net, liveSeed: l2.liveSeed, vaultPub: l2.vaultPub, esplora: null });
  await throws(() => stranger.inspectPsbt(PS.decodePsbt(PS.encodePsbt(online.exportPsbt(plan)))), /not in this wallet/);
});

// Write a wallet for the Python cross-check (tests/test_py.py reads it).
if (process.argv.includes('--export')) {
  const out = path.join(process.argv[process.argv.indexOf('--export') + 1]);
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, 'js-wallet.fidelock'), W.serializeWalletFile(wallet));
  fs.writeFileSync(path.join(out, 'js-keyfile.fidekey'), keyfile.text);
  const live = await W.unlockLive(wallet, 'live password 1');
  const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: new FakeChain() });
  // An unsigned vault payment for Python to sign, and what the signed one must be.
  const { live: l1, online } = await offlinePair();
  const plan = await online.plan({ from: 'vault', to: OUTSIDE, amount: 420000, feeRate: 2 });
  const unsigned = PS.encodePsbt(online.exportPsbt(plan));
  fs.writeFileSync(path.join(out, 'js-unsigned.psbt'), unsigned);
  const direct = await online.signVault(plan, wallet, l1, 'vault password 2', keyfile.material);
  fs.writeFileSync(path.join(out, 'js-expected.json'), JSON.stringify({
    live0: eng.live.key(0, 0).address, live_change0: eng.live.key(1, 0).address, vault0: eng.vault.key(0, 0).address,
    signed_hex: direct.hex, txid: direct.txid,
  }));
  // Notes sealed by the web app, and the web app's CSV for a sample history.
  fs.writeFileSync(path.join(out, 'js-notes.json'), JSON.stringify({ box: NT.sealNotes({ [T1]: 'from the web app' }, l1.liveSeed, wallet.id), id: wallet.id }));
  fs.writeFileSync(path.join(out, 'js-history.json'), JSON.stringify({ history: SAMPLE_HISTORY, notes: SAMPLE_NOTES }));
  fs.writeFileSync(path.join(out, 'js-history.csv'), NT.historyCsv(SAMPLE_HISTORY, SAMPLE_NOTES));
}

// Open a wallet written by the Python app (tests/run_all.sh runs Python first).
if (process.argv.includes('--import')) {
  const dir = process.argv[process.argv.indexOf('--import') + 1];
  await test('opens wallet made by the Python app', async () => {
    const f = W.parseWalletFile(fs.readFileSync(path.join(dir, 'py-wallet.fidelock'), 'utf8'));
    const live = await W.unlockLive(f, 'python password');
    const mat = W.keyfileMaterial(fs.readFileSync(path.join(dir, 'py-keyfile.fidekey')));
    await W.unlockVault(f, live, 'python vault pw', mat);
    const exp = JSON.parse(fs.readFileSync(path.join(dir, 'py-expected.json'), 'utf8'));
    const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: null });
    eq(eng.live.key(0, 0).address, exp.live0); eq(eng.vault.key(0, 0).address, exp.vault0);
  });
  await test('payment files from the Python app', async () => {
    // Python signed the web app's payment file: the web app accepts it unchanged.
    const jsWallet = W.parseWalletFile(fs.readFileSync(path.join(dir, 'js-wallet.fidelock'), 'utf8'));
    const live = await W.unlockLive(jsWallet, 'live password 1');
    const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: null });
    const expJs = JSON.parse(fs.readFileSync(path.join(dir, 'js-expected.json'), 'utf8'));
    const checked = eng.checkSignedPsbt(PS.decodePsbt(fs.readFileSync(path.join(dir, 'py-signed.psbt'))));
    eq(checked.hex, expJs.signed_hex); eq(checked.txid, expJs.txid);
    // The web app signs Python's payment file exactly as Python would.
    const f = W.parseWalletFile(fs.readFileSync(path.join(dir, 'py-wallet.fidelock'), 'utf8'));
    const pl = await W.unlockLive(f, 'python password');
    const mat = W.keyfileMaterial(fs.readFileSync(path.join(dir, 'py-keyfile.fidekey')));
    const peng = new G.Engine({ net: pl.net, liveSeed: pl.liveSeed, vaultPub: pl.vaultPub, esplora: null });
    const raw = fs.readFileSync(path.join(dir, 'py-unsigned.psbt'));
    eq(hx(PS.encodePsbt(PS.decodePsbt(raw))), hx(raw), 'same bytes from both encoders');
    const { psbt } = await peng.signPsbt(PS.decodePsbt(raw), f, pl, 'python vault pw', mat);
    const exp = JSON.parse(fs.readFileSync(path.join(dir, 'py-expected.json'), 'utf8'));
    eq(PS.extractTransaction(psbt).hex, exp.signed_hex);
  });
  await test('notes from the Python app', async () => {
    const f = W.parseWalletFile(fs.readFileSync(path.join(dir, 'py-wallet.fidelock'), 'utf8'));
    const pl = await W.unlockLive(f, 'python password');
    const box = JSON.parse(fs.readFileSync(path.join(dir, 'py-notes.json'), 'utf8'));
    eq(NT.openNotes(box, pl.liveSeed, f.id)[T2], 'from the command line');
  });
}

console.log(results.join('\n'));
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
