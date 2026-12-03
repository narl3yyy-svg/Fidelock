// Wallet engine: finds addresses in use, adds up balances, builds and signs payments
// for the live wallet and the cold vault. Used by the web app and the desktop app.

import { bytesToHex, hexToBytes, wipe, equalBytes } from './bytes.js';
import { fromSeed, fromPublic, derivePath, deriveChild, neuter, fingerprint } from './bip32.js';
import { p2wpkhAddress, p2wpkhScript, addressToScript, scriptToAddress } from './networks.js';
import { buildTransaction, buildReplacement, signTransaction, estimateVsize, verifyInputSignature } from './tx.js';
import { isSigned, extractTransaction, psbtTxid } from './psbt.js';
import { accountPath, unlockVault } from './walletfile.js';

// Servers send far more per transaction than Fidelock uses (scripts as text, signatures,
// sizes, block hashes). Keeping only what is used makes the cached history several
// times smaller.
function slimTx(t) {
  const st = t.status || {};
  return {
    txid: t.txid, fee: t.fee, weight: t.weight,
    status: { confirmed: !!st.confirmed, block_time: st.block_time },
    vin: (t.vin || []).map((v) => ({
      txid: v.txid, vout: v.vout, sequence: v.sequence,
      prevout: v.prevout ? { scriptpubkey_address: v.prevout.scriptpubkey_address, value: v.prevout.value } : null,
    })),
    vout: (t.vout || []).map((o) => ({ scriptpubkey: o.scriptpubkey, scriptpubkey_address: o.scriptpubkey_address, value: o.value })),
  };
}
const slimUtxo = (u) => ({ txid: u.txid, vout: u.vout, value: u.value, status: { confirmed: !!(u.status && u.status.confirmed) } });

const GAP = { 0: 20, 1: 10 };
const INFO_TTL_MS = 10000;
const MAX_TX_PAGES = 40; // 25 transactions each  // receive chain, change chain (full scan)
const QUICK = { 0: 3, 1: 2 };  // quick refresh look-ahead

class Account {
  constructor(name, node, net) {
    this.name = name;
    this.node = node; // account-level node (private key only for an unlocked live account)
    this.net = net;
    this.chains = { 0: deriveChild(neuter(node), 0), 1: deriveChild(neuter(node), 1) };
    this.cache = new Map();
    this.reset();
  }
  reset() {
    this.used = { 0: -1, 1: -1 };
    this.confirmed = 0;
    this.pending = 0;
    this.utxos = [];
    this.addresses = new Map(); // address -> { chain, index, pubkey }
  }
  key(chain, index) {
    const id = chain + '/' + index;
    let k = this.cache.get(id);
    if (!k) {
      const child = deriveChild(this.chains[chain], index);
      k = { chain, index, pubkey: child.publicKey, address: p2wpkhAddress(child.publicKey, this.net), script: p2wpkhScript(child.publicKey) };
      this.cache.set(id, k);
    }
    return k;
  }
  nextIndex(chain) { return this.used[chain] + 1; }
  receiveAddress() { return this.key(0, this.nextIndex(0)).address; }
  changeKey() { return this.key(1, this.nextIndex(1)); }
  get total() { return this.confirmed + this.pending; }
}

export class Engine {
  constructor({ net, liveSeed, vaultPub, esplora }) {
    this.net = net;
    this.esplora = esplora;
    const liveAcct = derivePath(fromSeed(liveSeed), accountPath(net));
    this.live = new Account('live', liveAcct, net);
    this.vault = new Account('vault', fromPublic(vaultPub.publicKey, vaultPub.chainCode), net);
    this.history = [];
    this.lastSync = 0;
    this.addrCache = new Map();
    this.infoCache = new Map();
  }

  account(name) {
    if (name === 'live') return this.live;
    if (name === 'vault') return this.vault;
    throw new Error('unknown account');
  }

  lock() {
    if (this.live.node.privateKey) wipe(this.live.node.privateKey);
    this.live.node = neuter(this.live.node);
    this.closed = true; // a sync still running stops at its next step
    this.addrCache.clear();
    this.infoCache.clear();
    this.history = [];
  }

  // Scans one chain of addresses. `lookahead` is how many unused addresses in a row
  // end the scan: the full gap limit on a full scan, a few on a quick refresh
  // (Fidelock only ever hands out the first unused address, so new coins can only
  // land there). Coins and history are only downloaded again for addresses whose
  // totals changed since the last scan.
  // knownUsed: the highest index found in use before. A quick scan always goes at least
  // that far, so coins on an address after a run of unused ones are never dropped.
  async _scanChain(acct, chain, seen, lookahead, reuse = false, knownUsed = -1) {
    let index = 0, gap = 0;
    const found = [];
    while (gap < lookahead || index <= knownUsed) {
      if (this.closed) throw new Error('The wallet was locked.');
      const batch = [];
      const n = gap < lookahead ? Math.min(5, lookahead - gap) : Math.min(5, knownUsed - index + 1);
      for (let i = 0; i < n; i++) batch.push(acct.key(chain, index + i));
      const infos = await Promise.all(batch.map((k) => this._addressInfo(k.address, reuse)));
      for (let i = 0; i < batch.length; i++) {
        const k = batch[i], info = infos[i];
        const cs = info.chain_stats, ms = info.mempool_stats;
        acct.addresses.set(k.address, k);
        if (cs.tx_count + ms.tx_count > 0) {
          acct.used[chain] = k.index;
          gap = 0;
          const sig = [cs.tx_count, cs.funded_txo_sum, cs.spent_txo_sum, ms.tx_count, ms.funded_txo_sum, ms.spent_txo_sum].join(':');
          found.push({ k, sig, total: cs.tx_count + ms.tx_count, balance: cs.funded_txo_sum - cs.spent_txo_sum + ms.funded_txo_sum - ms.spent_txo_sum });
        } else gap++;
      }
      index += batch.length;
    }
    await Promise.all(found.map(async ({ k, sig, total, balance }) => {
      let entry = this.addrCache.get(k.address);
      // Pending payments are always downloaded again: a payment replaced by a speed-up
      // or cancel leaves the address totals unchanged, so its signature alone cannot tell.
      if (!entry || entry.sig !== sig || entry.pending) {
        const [utxos, first] = await Promise.all([balance > 0 ? this.esplora.utxos(k.address) : [], this.esplora.txs(k.address)]);
        const txs = await this._allTxs(k.address, first, total);
        entry = { sig, utxos: utxos.map(slimUtxo), txs: txs.map(slimTx), pending: txs.some((t) => !t.status || !t.status.confirmed) };
        this.addrCache.set(k.address, entry);
      }
      for (const u of entry.utxos) {
        acct.utxos.push({ txid: u.txid, vout: u.vout, value: u.value, confirmed: !!(u.status && u.status.confirmed), pubkey: k.pubkey, path: [chain, k.index], address: k.address });
      }
      for (const t of entry.txs) seen.set(t.txid, t);
    }));
  }

  // Servers send an address's newest 25 confirmed transactions; older ones come in pages.
  // Fetches them all (up to MAX_TX_PAGES pages) so the history and its export are complete.
  async _allTxs(address, txs, total) {
    const all = txs.slice();
    const have = new Set(all.map((t) => t.txid));
    for (let page = 0; all.length < total && page < MAX_TX_PAGES; page++) {
      let last = null;
      for (let i = all.length - 1; i >= 0 && !last; i--) if (all[i].status && all[i].status.confirmed) last = all[i];
      if (!last || !this.esplora.txsChain) break;
      const fresh = (await this.esplora.txsChain(address, last.txid)).filter((t) => !have.has(t.txid));
      if (!fresh.length) break;
      for (const t of fresh) { have.add(t.txid); all.push(t); }
    }
    return all;
  }

  // Address totals. Only the full scan that directly follows the quick first scan reuses
  // answers (a few seconds old at most); every other scan asks the server again.
  async _addressInfo(address, reuse) {
    const hit = reuse && this.infoCache.get(address);
    if (hit && Date.now() - hit.at < INFO_TTL_MS) return hit.info;
    const info = await this.esplora.address(address);
    this.infoCache.set(address, { info, at: Date.now() });
    return info;
  }

  // full: scan the whole gap limit (on unlock and manual refresh). quickFirst: a quick
  // look-ahead even on the first scan, to show balances sooner (a full scan follows).
  async sync(full = true, quickFirst = false, reuseRecent = false) {
    const seen = new Map();
    const next = { live: new Account('live', this.live.node, this.net), vault: new Account('vault', this.vault.node, this.net) };
    next.live.cache = this.live.cache;
    next.vault.cache = this.vault.cache;
    const quick = quickFirst || (!full && this.lastSync > 0);
    const look = (chain) => (quick ? QUICK[chain] : GAP[chain]);
    await Promise.all([0, 1].flatMap((c) => [
      this._scanChain(next.live, c, seen, look(c), reuseRecent, this.live.used[c]),
      this._scanChain(next.vault, c, seen, look(c), reuseRecent, this.vault.used[c]),
    ]));
    for (const a of [next.live, next.vault]) {
      for (const u of a.utxos) { if (u.confirmed) a.confirmed += u.value; else a.pending += u.value; }
    }
    this.live = next.live;
    this.vault = next.vault;
    this.history = this._history(seen);
    this.lastSync = Date.now();
  }

  _history(seen) {
    const owner = (addr) => (this.live.addresses.has(addr) ? 'live' : this.vault.addresses.has(addr) ? 'vault' : null);
    const items = [];
    for (const t of seen.values()) {
      const delta = { live: 0, vault: 0 };
      let external = 0;
      for (const vin of t.vin) {
        const o = vin.prevout && owner(vin.prevout.scriptpubkey_address);
        if (o) delta[o] -= vin.prevout.value;
      }
      for (const vout of t.vout) {
        const o = owner(vout.scriptpubkey_address);
        if (o) delta[o] += vout.value; else external += vout.value;
      }
      let kind;
      if (delta.live < 0 && delta.vault > 0) kind = 'to-vault';
      else if (delta.vault < 0 && delta.live > 0) kind = 'to-live';
      else if (delta.live + delta.vault > 0) kind = 'received';
      else if (external === 0) kind = 'self'; // everything came back: a cancelled payment
      else kind = 'sent';
      items.push({
        txid: t.txid, kind, live: delta.live, vault: delta.vault, external, fee: t.fee,
        confirmed: !!t.status.confirmed, time: t.status.block_time || Math.floor(Date.now() / 1000),
        raw: t,
      });
    }
    items.sort((a, b) => (a.confirmed - b.confirmed) || (b.time - a.time));
    return items;
  }

  // Coins that are safe to spend: confirmed, or our own unconfirmed change.
  spendable(acct) {
    return acct.utxos.filter((u) => u.confirmed || u.path[0] === 1);
  }

  async plan({ from, to, amount, sendMax, feeRate }) {
    const acct = this.account(from);
    let recipient;
    if (to === 'live' || to === 'vault') {
      if (to === from) throw new Error('Choose a different destination.');
      const dest = this.account(to);
      const k = dest.key(0, dest.nextIndex(0));
      recipient = { script: k.script, type: 'p2wpkh', address: k.address };
    } else {
      const { script, type } = addressToScript(to, this.net);
      recipient = { script, type, address: to.trim() };
      if (this.vault.addresses.has(recipient.address) && from === 'live') { /* moving to own vault is fine */ }
    }
    const utxos = this.spendable(acct);
    if (!utxos.length) throw new Error(acct.utxos.length ? 'Your coins are still waiting for their first confirmation.' : 'There are no coins to spend.');
    let height = 0;
    try { height = await this.esplora.tipHeight(); } catch { height = 0; }
    const change = acct.changeKey();
    const built = buildTransaction({
      utxos, recipient: { ...recipient, value: amount }, feeRate, changeScript: change.script, sendMax, locktime: height,
    });
    return { ...built, from, to, recipient, changeAddress: built.tx.outputs.length > 1 ? change.address : null };
  }

  _owner(addr) { return this.live.addresses.has(addr) ? 'live' : this.vault.addresses.has(addr) ? 'vault' : null; }

  // Whether an unconfirmed payment can be sped up or cancelled, and from which account.
  // Returns { ok: true, from } or { ok: false, why }.
  replaceable(item) {
    if (!item || !item.raw) return { ok: false, why: 'Payment not found. Refresh and try again.' };
    if (item.confirmed) return { ok: false, why: 'This payment has already confirmed, so it can no longer be changed.' };
    const owners = new Set(item.raw.vin.map((v) => v.prevout && this._owner(v.prevout.scriptpubkey_address)));
    if (owners.has(null) || owners.has(undefined)) {
      return { ok: false, why: owners.size === 1 ? 'Only the sender can speed up a payment you received. It confirms once a miner includes it.' : 'This payment also spends coins from another wallet, so Fidelock cannot change it.' };
    }
    if (owners.size !== 1) return { ok: false, why: 'This payment spends coins from both accounts, so Fidelock cannot change it.' };
    if (!item.raw.vin.every((v) => v.sequence < 0xfffffffe)) return { ok: false, why: 'This payment did not allow replacement.' };
    const later = this.history.find((t) => !t.confirmed && t.raw && t.txid !== item.txid && t.raw.vin.some((v) => v.txid === item.txid));
    if (later) return { ok: false, why: 'A newer payment uses the change from this one, so this one cannot be changed. Speeding up the newer payment also speeds up this one.' };
    return { ok: true, from: [...owners][0] };
  }

  // A replacement for an unconfirmed payment: cancel = false speeds it up (same
  // payment, higher fee); cancel = true sends the coins back to the paying account.
  async planReplacement({ txid, feeRate, cancel = false }) {
    const item = this.history.find((t) => t.txid === txid);
    const r = this.replaceable(item);
    if (!r.ok) throw new Error(r.why);
    const acct = this.account(r.from);
    const raw = item.raw;
    const inputs = raw.vin.map((v) => {
      const k = acct.addresses.get(v.prevout.scriptpubkey_address);
      return { txid: v.txid, vout: v.vout, value: v.prevout.value, pubkey: k.pubkey, path: [k.chain, k.index] };
    });
    const outputs = raw.vout.map((o) => {
      const own = this._owner(o.scriptpubkey_address);
      return { script: hexToBytes(o.scriptpubkey), value: o.value, address: o.scriptpubkey_address, mine: own === r.from ? 'same' : own ? 'other' : null };
    });
    const external = outputs.filter((o) => !o.mine);
    const moved = outputs.filter((o) => o.mine === 'other');
    const original = external.length
      ? { to: external[0].address, amount: external.reduce((s, o) => s + o.value, 0) }
      : moved.length
        ? { to: r.from === 'live' ? 'vault' : 'live', amount: moved.reduce((s, o) => s + o.value, 0) }
        : { to: r.from, amount: outputs.reduce((s, o) => s + o.value, 0) }; // a cancel: coins coming back
    if (cancel && !external.length) throw new Error('Only a payment to someone else can be cancelled. Speed it up instead.');
    let height = 0;
    try { height = await this.esplora.tipHeight(); } catch { height = 0; }
    const oldVsize = raw.weight ? Math.ceil(raw.weight / 4) : estimateVsize(inputs.length, outputs.map((o) => o.script));
    const extraUtxos = cancel ? [] : this.spendable(acct).filter((u) => u.txid !== txid);
    const built = buildReplacement({
      inputs, outputs, oldFee: raw.fee, oldVsize, feeRate, changeScript: acct.changeKey().script, extraUtxos, cancel, locktime: height,
    });
    return {
      ...built, from: r.from, replaces: txid, cancel, oldFee: raw.fee, original,
      to: cancel ? r.from : original.to, amount: cancel ? built.tx.outputs[0].value : original.amount,
      recipient: { address: cancel ? null : original.to },
    };
  }

  // Signs a plan from the live wallet (already unlocked).
  signLive(plan) {
    if (plan.from !== 'live') throw new Error('wrong account');
    if (!this.live.node.privateKey) throw new Error('The wallet is locked.');
    const node = this.live.node;
    return signTransaction(plan.tx, (inp) => deriveChild(deriveChild(node, inp.path[0]), inp.path[1]).privateKey);
  }

  // Signs a plan from the cold vault. Needs the vault password and key file.
  async signVault(plan, file, liveUnlocked, vaultPassword, keyfile) {
    if (plan.from !== 'vault') throw new Error('wrong account');
    const seed = await unlockVault(file, liveUnlocked, vaultPassword, keyfile);
    try {
      const node = derivePath(fromSeed(seed), accountPath(this.net));
      const signed = signTransaction(plan.tx, (inp) => deriveChild(deriveChild(node, inp.path[0]), inp.path[1]).privateKey);
      wipe(node.privateKey);
      return signed;
    } finally { wipe(seed); }
  }

  broadcast(signed) { return this.esplora.broadcast(signed.hex, signed.txid); }

  // ---------- offline signing (payment files, BIP174) ----------
  // Key origins in payment files use the account key's fingerprint and chain/index.
  accountFingerprints() { return { live: fingerprint(this.live.node), vault: fingerprint(this.vault.node) }; }

  _ownKeyByScript(script) {
    for (const acct of [this.live, this.vault]) {
      for (const k of acct.cache.values()) if (equalBytes(k.script, script)) return { account: acct.name, ...k };
    }
    return null;
  }

  // An unsigned payment file for a plan, to be signed on an offline computer.
  exportPsbt(plan) {
    const fp = this.accountFingerprints();
    return {
      tx: {
        version: plan.tx.version, locktime: plan.tx.locktime,
        inputs: plan.tx.inputs.map((i) => ({ txid: i.txid, vout: i.vout, sequence: i.sequence })),
        outputs: plan.tx.outputs.map((o) => ({ script: o.script, value: o.value })),
      },
      inputs: plan.tx.inputs.map((i) => ({
        utxo: { value: i.value, script: p2wpkhScript(i.pubkey) },
        derivations: [{ pubkey: i.pubkey, fingerprint: fp[plan.from], path: i.path }], finalWitness: null, unknown: [],
      })),
      outputs: plan.tx.outputs.map((o) => {
        const k = this._ownKeyByScript(o.script);
        return { derivations: k ? [{ pubkey: k.pubkey, fingerprint: fp[k.account], path: [k.chain, k.index] }] : [], unknown: [] };
      }),
      globalUnknown: [],
    };
  }

  // Checks a payment file against this wallet and describes it: which account pays,
  // where every output goes (verifying the ones that claim to come back to this wallet),
  // and the fee. Throws if any coin is not this wallet's.
  inspectPsbt(p) {
    const fp = this.accountFingerprints();
    const accountOf = (d) => (equalBytes(d.fingerprint, fp.vault) ? 'vault' : equalBytes(d.fingerprint, fp.live) ? 'live' : null);
    const keyAt = (account, path) => (path.length === 2 && (path[0] === 0 || path[0] === 1) && path[1] < 0x80000000 ? this.account(account).key(path[0], path[1]) : null);
    let from = null, inTotal = 0;
    const inputKeys = p.inputs.map((inp) => {
      const d = inp.derivations.find((x) => accountOf(x));
      const account = d && accountOf(d);
      const k = account && keyAt(account, d.path);
      if (!k || !inp.utxo || !equalBytes(k.pubkey, d.pubkey) || !equalBytes(k.script, inp.utxo.script)) {
        throw new Error('This payment file spends coins that are not in this wallet. It may be for another wallet, or it has been changed.');
      }
      if (from && from !== account) throw new Error('This payment file spends coins from both accounts, which Fidelock never does.');
      from = account;
      inTotal += inp.utxo.value;
      return { pubkey: k.pubkey, path: [k.chain, k.index] };
    });
    const outputs = p.tx.outputs.map((o, n) => {
      const d = p.outputs[n].derivations.find((x) => accountOf(x));
      let mine = null;
      if (d) {
        const k = keyAt(accountOf(d), d.path);
        if (!k || !equalBytes(k.script, o.script)) throw new Error('This payment file says an output comes back to this wallet, but it does not. Do not sign it.');
        mine = accountOf(d);
      }
      return { value: o.value, script: o.script, address: scriptToAddress(o.script, this.net), mine };
    });
    const outTotal = outputs.reduce((s, o) => s + o.value, 0);
    const fee = inTotal - outTotal;
    if (fee < 0) throw new Error('This payment file pays out more than it spends. It is damaged.');
    const external = outputs.filter((o) => !o.mine);
    const moved = outputs.filter((o) => o.mine && o.mine !== from);
    return {
      from, outputs, fee, inTotal, inputKeys, txid: psbtTxid(p), signed: isSigned(p),
      vsize: estimateVsize(p.tx.inputs.length, p.tx.outputs.map((o) => o.script)),
      to: external.length ? external[0].address : moved.length ? moved[0].mine : from,
      amount: external.length ? external.reduce((s, o) => s + o.value, 0) : moved.reduce((s, o) => s + o.value, 0),
    };
  }

  // Signs a payment file (on the offline computer). The vault needs the password and key file.
  async signPsbt(p, file, liveUnlocked, password, keyfile) {
    const info = this.inspectPsbt(p);
    if (info.signed) throw new Error('This payment file is already signed. Send it from your online computer.');
    const tx = {
      ...p.tx,
      inputs: p.tx.inputs.map((i, n) => ({ ...i, value: p.inputs[n].utxo.value, ...info.inputKeys[n] })),
      outputs: p.tx.outputs.map((o) => ({ ...o })),
    };
    const plan = { from: info.from, tx };
    const signed = info.from === 'vault' ? await this.signVault(plan, file, liveUnlocked, password, keyfile) : this.signLive(plan);
    return { psbt: { ...p, inputs: p.inputs.map((inp, n) => ({ ...inp, finalWitness: tx.inputs[n].witness })) }, txid: signed.txid };
  }

  // Checks a signed payment file (on the online computer): every coin is this wallet's
  // and every signature is valid. Returns the description plus the transaction to send.
  checkSignedPsbt(p) {
    const info = this.inspectPsbt(p);
    const ex = extractTransaction(p);
    ex.tx.inputs.forEach((inp, n) => {
      const pub = inp.witness[1];
      if (!pub || !equalBytes(p2wpkhScript(pub), p.inputs[n].utxo.script) || !verifyInputSignature(ex.tx, n)) {
        throw new Error('A signature in this payment file is not valid. Sign it again on your offline computer.');
      }
    });
    return { ...info, hex: ex.hex, txid: ex.txid, vsize: ex.vsize };
  }
}

export { bytesToHex };
