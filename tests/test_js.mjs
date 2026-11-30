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
const NW = await core('nwc.js');
const L = await core('lightning.js');
const Q = await core('qr.js');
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
await test('HKDF matches OpenSSL', () => {
  const ikm = randomBytes(32), salt = randomBytes(16), info = randomBytes(12);
  const ref = Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 76)).toString('hex');
  eq(hx(H.hkdfExpand(H.hkdfExtract(salt, ikm), info, 76)), ref);
});
await test('PBKDF2-SHA512 matches OpenSSL', async () => {
  const pw = utf8('pässwörd'), salt = randomBytes(16);
  eq(hx(await H.pbkdf2Sha512(pw, salt, 1000, 32)), crypto.pbkdf2Sync(pw, salt, 1000, 32, 'sha512').toString('hex'));
});
await test('base64 round trip matches Node', () => {
  for (let n = 0; n < 70; n++) { const b = randomBytes(n); eq(B.toBase64(b), Buffer.from(b).toString('base64')); eq(hx(B.fromBase64(B.toBase64(b))), hx(b)); }
});
await test('BIP340 vectors', () => {
  for (const [sk, pk, aux, msg, sig] of V.bip340) {
    eq(hx(S.schnorrPublicKey(bx(sk))).toUpperCase(), pk);
    eq(hx(S.schnorrSign(bx(msg), bx(sk), bx(aux))).toUpperCase(), sig);
    ok(S.schnorrVerify(bx(sig), bx(msg), bx(pk)));
    const t = bx(sig); t[7] ^= 1; ok(!S.schnorrVerify(t, bx(msg), bx(pk)));
  }
});
await test('RFC 6979 vector', () => {
  const s = S.ecdsaSign(H.sha256(utf8(V.rfc6979.message)), bx(V.rfc6979.priv));
  eq(s.r.toString(16), V.rfc6979.r); eq(s.s.toString(16), V.rfc6979.s);
});
await test('ECDSA and ECDH agree with OpenSSL', () => {
  for (let i = 0; i < 25; i++) {
    const priv = randomBytes(32), pub = S.getPublicKey(priv);
    const ec = crypto.createECDH('secp256k1'); ec.setPrivateKey(Buffer.from(priv));
    eq(ec.getPublicKey('hex', 'compressed'), hx(pub), 'pubkey');
    const msg = randomBytes(40);
    const der = S.signatureToDER(S.ecdsaSign(H.sha256(msg), priv));
    const [x, y] = S.decodePoint(pub);
    const jwk = { kty: 'EC', crv: 'secp256k1', x: Buffer.from(B.bigIntToBytes(x, 32)).toString('base64url'), y: Buffer.from(B.bigIntToBytes(y, 32)).toString('base64url') };
    ok(crypto.verify('sha256', msg, crypto.createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(der)), 'openssl verifies ours');
    const other = randomBytes(32), ec2 = crypto.createECDH('secp256k1'); ec2.setPrivateKey(Buffer.from(other));
    eq(hx(S.ecdhX(priv, S.getPublicKey(other))), ec.computeSecret(ec2.getPublicKey()).toString('hex'), 'ecdh');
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
await test('coin selection and signing', () => {
  for (let trial = 0; trial < 40; trial++) {
    const keys = [...Array(1 + (trial % 6))].map(() => randomBytes(32));
    const utxos = keys.map((k, i) => ({ txid: hx(randomBytes(32)), vout: i, value: 1000 + Math.floor(Math.random() * 400000), confirmed: true, pubkey: S.getPublicKey(k), path: [0, i] }));
    const total = utxos.reduce((s, u) => s + u.value, 0);
    const recipient = { script: N.p2wpkhScript(S.getPublicKey(randomBytes(32))), type: 'p2wpkh', value: Math.max(294, Math.floor(total * Math.random() * 0.9)) };
    const sendMax = trial % 5 === 0;
    let built;
    try { built = T.buildTransaction({ utxos, recipient, feeRate: 1 + (trial % 30), changeScript: N.p2wpkhScript(S.getPublicKey(randomBytes(32))), sendMax }); } catch (e) { ok(/Not enough|too small/.test(e.message), e.message); continue; }
    const signed = T.signTransaction(built.tx, (inp) => keys[inp.path[1]].slice());
    const inT = built.tx.inputs.reduce((s, i) => s + i.value, 0), outT = built.tx.outputs.reduce((s, o) => s + o.value, 0);
    eq(inT - outT, built.fee, 'fee balance');
    ok(signed.vsize <= built.vsize, 'estimate is an upper bound');
    ok(built.fee >= Math.ceil(signed.vsize * (1 + (trial % 30))), 'fee rate met');
    if (!sendMax) eq(built.tx.outputs[0].value, recipient.value, 'amount');
    for (const o of built.tx.outputs) ok(o.value >= 294, 'no dust outputs');
  }
});
await test('NIP-44 vectors and padding', () => {
  for (const [a, b, ck] of V.nip44.conversation_keys) eq(hx(NW.nip44ConversationKey(bx(a), bx(b))), ck);
  for (const [s1, s2, ck, nonce, pt, payload] of V.nip44.encrypt) {
    eq(hx(NW.nip44ConversationKey(bx(s1), S.schnorrPublicKey(bx(s2)))), ck);
    eq(NW.nip44Encrypt(pt, bx(ck), bx(nonce)), payload);
    eq(NW.nip44Decrypt(payload, bx(ck)), pt);
  }
  for (const [a, b] of V.nip44.padded_len) eq(NW.calcPaddedLen(a), b, 'pad ' + a);
});
await test('NIP-04 and Nostr events', async () => {
  const a = randomBytes(32), b = randomBytes(32);
  eq(await NW.nip04Decrypt(await NW.nip04Encrypt('héllo', a, S.schnorrPublicKey(b)), b, S.schnorrPublicKey(a)), 'héllo');
  const ev = NW.signEvent({ kind: 23194, created_at: 1700000000, tags: [['p', 'ab'.repeat(32)]], content: 'x' }, a);
  ok(NW.verifyEvent(ev)); ev.content = 'y'; ok(!NW.verifyEvent(ev));
});
await test('BOLT11 decoding', () => {
  const inv = L.decodeInvoice(V.bolt11.invoice);
  eq(inv.amountSats, V.bolt11.amount_sats); eq(inv.description, V.bolt11.description);
  eq(inv.expiry, V.bolt11.expiry); eq(inv.paymentHash, V.bolt11.payment_hash); eq(inv.network, 'mainnet');
  ok(L.looksLikeInvoice('lightning:' + V.bolt11.invoice.toUpperCase()));
  ok(L.looksLikeLightningAddress('satoshi@example.com'));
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
  await throws(() => W.unlockVault(parsed, live, 'wrong vault pw!', keyfile.material), /Wrong vault password/);
  await throws(() => W.unlockVault(parsed, live, 'vault password 2', W.makeKeyfile().material), /not the key file/);
  await throws(() => W.unlockVault(parsed, live, 'live password 1', keyfile.material), /Wrong vault password/);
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
await test('encrypted preferences', async () => {
  const live = await W.unlockLive(wallet, 'live password 1');
  const box = W.sealPrefs(live.liveKey, wallet, { nwc: 'secret' });
  eq(W.openPrefs(live.liveKey, wallet, box).nwc, 'secret');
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
  await throws(() => eng.signVault(p2, wallet, live, 'nope nope nope', keyfile.material), /Wrong vault password/);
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

// Write a wallet for the Python cross-check (tests/test_py.py reads it).
if (process.argv.includes('--export')) {
  const out = path.join(process.argv[process.argv.indexOf('--export') + 1]);
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, 'js-wallet.fidelock'), W.serializeWalletFile(wallet));
  fs.writeFileSync(path.join(out, 'js-keyfile.fidekey'), keyfile.text);
  const live = await W.unlockLive(wallet, 'live password 1');
  const eng = new G.Engine({ net: live.net, liveSeed: live.liveSeed, vaultPub: live.vaultPub, esplora: new FakeChain() });
  fs.writeFileSync(path.join(out, 'js-expected.json'), JSON.stringify({
    live0: eng.live.key(0, 0).address, live_change0: eng.live.key(1, 0).address, vault0: eng.vault.key(0, 0).address,
    prefs: W.sealPrefs(live.liveKey, wallet, { nwc: 'nostr+walletconnect://test' }),
  }));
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
    eq(W.openPrefs(live.liveKey, f, exp.prefs).nwc, 'py');
    const b = bx(exp.nip_priv_b);
    eq(await NW.nip04Decrypt(exp.nip04, b, bx(exp.nip_pub_a)), 'from python ✓', 'nip04 cross');
    eq(NW.nip44Decrypt(exp.nip44, NW.nip44ConversationKey(b, bx(exp.nip_pub_a))), 'from python ✓', 'nip44 cross');
  });
}

console.log(results.join('\n'));
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
