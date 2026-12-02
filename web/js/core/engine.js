// Wallet engine: finds addresses in use, adds up balances, builds and signs payments
// for the live wallet and the cold vault. Used by the web app and the desktop app.

import { bytesToHex, hexToBytes, wipe } from './bytes.js';
import { fromSeed, fromPublic, derivePath, deriveChild, neuter } from './bip32.js';
import { p2wpkhAddress, p2wpkhScript, addressToScript } from './networks.js';
import { buildTransaction, buildReplacement, signTransaction, estimateVsize } from './tx.js';
import { accountPath, unlockVault } from './walletfile.js';

const GAP = { 0: 20, 1: 10 };  // receive chain, change chain (full scan)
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
  }

  account(name) {
    if (name === 'live') return this.live;
    if (name === 'vault') return this.vault;
    throw new Error('unknown account');
  }

  lock() {
    if (this.live.node.privateKey) wipe(this.live.node.privateKey);
    this.live.node = neuter(this.live.node);
  }

  // Scans one chain of addresses. `lookahead` is how many unused addresses in a row
  // end the scan: the full gap limit on a full scan, a few on a quick refresh
  // (Fidelock only ever hands out the first unused address, so new coins can only
  // land there). Coins and history are only downloaded again for addresses whose
  // totals changed since the last scan.
  async _scanChain(acct, chain, seen, lookahead) {
    let index = 0, gap = 0;
    const found = [];
    while (gap < lookahead) {
      const batch = [];
      for (let i = 0; i < Math.min(5, lookahead - gap); i++) batch.push(acct.key(chain, index + i));
      const infos = await Promise.all(batch.map((k) => this.esplora.address(k.address)));
      for (let i = 0; i < batch.length; i++) {
        const k = batch[i], info = infos[i];
        const cs = info.chain_stats, ms = info.mempool_stats;
        acct.addresses.set(k.address, k);
        if (cs.tx_count + ms.tx_count > 0) {
          acct.used[chain] = k.index;
          gap = 0;
          const sig = [cs.tx_count, cs.funded_txo_sum, cs.spent_txo_sum, ms.tx_count, ms.funded_txo_sum, ms.spent_txo_sum].join(':');
          found.push({ k, sig, balance: cs.funded_txo_sum - cs.spent_txo_sum + ms.funded_txo_sum - ms.spent_txo_sum });
        } else gap++;
      }
      index += batch.length;
    }
    await Promise.all(found.map(async ({ k, sig, balance }) => {
      let entry = this.addrCache.get(k.address);
      // Pending payments are always downloaded again: a payment replaced by a speed-up
      // or cancel leaves the address totals unchanged, so its signature alone cannot tell.
      if (!entry || entry.sig !== sig || entry.pending) {
        const [utxos, txs] = await Promise.all([balance > 0 ? this.esplora.utxos(k.address) : [], this.esplora.txs(k.address)]);
        entry = { sig, utxos, txs, pending: txs.some((t) => !t.status || !t.status.confirmed) };
        this.addrCache.set(k.address, entry);
      }
      for (const u of entry.utxos) {
        acct.utxos.push({ txid: u.txid, vout: u.vout, value: u.value, confirmed: !!(u.status && u.status.confirmed), pubkey: k.pubkey, path: [chain, k.index], address: k.address });
      }
      for (const t of entry.txs) seen.set(t.txid, t);
    }));
  }

  // full: scan the whole gap limit (on unlock and manual refresh).
  async sync(full = true) {
    const seen = new Map();
    const next = { live: new Account('live', this.live.node, this.net), vault: new Account('vault', this.vault.node, this.net) };
    next.live.cache = this.live.cache;
    next.vault.cache = this.vault.cache;
    const quick = !full && this.lastSync > 0;
    const look = (chain) => (quick ? QUICK[chain] : GAP[chain]);
    await Promise.all([0, 1].flatMap((c) => [this._scanChain(next.live, c, seen, look(c)), this._scanChain(next.vault, c, seen, look(c))]));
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
}

export { bytesToHex };
