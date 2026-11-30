// Client for the Esplora REST API (mempool.space, blockstream.info, or your own
// server). Tries each server in order. No dependencies.

const TIMEOUT_MS = 12000;

export class Esplora {
  constructor(servers) {
    this.servers = servers.map((s) => s.replace(/\/+$/, ''));
    if (!this.servers.length) throw new Error('No blockchain server configured.');
    this.active = 0;
    this.queue = [];
    this.running = 0;
    this.limit = 3;
    this.nextSlot = 0;
  }

  // One attempt against one server, spaced a little apart from the previous request.
  async _fetchOne(base, path, opts) {
    const now = Date.now();
    const wait = Math.max(0, this.nextSlot - now);
    this.nextSlot = Math.max(now, this.nextSlot) + 60;
    if (wait) await sleep(wait);
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    try {
      return await fetch(base + path, { ...opts, signal: ctl.signal, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store' });
    } finally { clearTimeout(timer); }
  }

  // Public servers rate-limit bursts. Their "slow down" replies often lack CORS
  // headers, so a browser sees them as network errors. A failing server is skipped
  // at once in favour of the next one; when every server fails, wait and try again.
  async _request(path, opts = {}) {
    let lastErr;
    for (let round = 0; round < 4; round++) {
      for (let n = 0; n < this.servers.length; n++) {
        const idx = (this.active + n) % this.servers.length;
        try {
          const res = await this._fetchOne(this.servers[idx], path, opts);
          if (res.status === 429 || res.status >= 500) throw new Error(`server busy (${res.status})`);
          this.active = idx;
          return res;
        } catch (e) { lastErr = e; }
      }
      if (round < 3) await sleep(2000 * 2 ** round);
    }
    throw new Error('Could not reach the blockchain server. Check your connection. (' + (lastErr && lastErr.message) + ')');
  }

  // Limits parallel requests so public servers do not rate-limit us.
  _limited(fn) {
    return new Promise((resolve, reject) => {
      const run = async () => {
        this.running++;
        try { resolve(await fn()); } catch (e) { reject(e); } finally {
          this.running--;
          const next = this.queue.shift();
          if (next) next();
        }
      };
      if (this.running < this.limit) run(); else this.queue.push(run);
    });
  }

  async getJSON(path) {
    return this._limited(async () => {
      const res = await this._request(path);
      if (!res.ok) throw new Error(`The blockchain server answered ${res.status} for ${path}`);
      return res.json();
    });
  }

  async getText(path) {
    return this._limited(async () => {
      const res = await this._request(path);
      if (!res.ok) throw new Error(`The blockchain server answered ${res.status} for ${path}`);
      return (await res.text()).trim();
    });
  }

  address(addr) { return this.getJSON(`/address/${encodeURIComponent(addr)}`); }
  utxos(addr) { return this.getJSON(`/address/${encodeURIComponent(addr)}/utxo`); }
  txs(addr) { return this.getJSON(`/address/${encodeURIComponent(addr)}/txs`); }
  async tipHeight() {
    const h = Number(await this.getText('/blocks/tip/height'));
    if (!Number.isSafeInteger(h) || h < 0) throw new Error('Invalid block height from server.');
    return h;
  }

  // The bitcoin price in US dollars, for showing what an amount is worth. Asked from the same
  // blockchain servers (mempool.space publishes it at /v1/prices); servers that do not offer
  // it are skipped, and without one the app simply shows no dollar amounts. Nothing about the
  // wallet is sent: it is the same request for everyone.
  async usdPrice() {
    for (const base of this.servers) {
      try {
        const res = await this._fetchOne(base, '/v1/prices', {});
        if (!res.ok) continue;
        const usd = Number((await res.json()).USD);
        if (Number.isFinite(usd) && usd > 0) return usd;
      } catch { /* try the next server */ }
    }
    return null;
  }

  async feeRates() {
    const est = await this.getJSON('/fee-estimates');
    // Estimates are advice from a server that could be wrong; keep them in a sane range.
    const pick = (...targets) => {
      for (const t of targets) if (typeof est[t] === 'number' && est[t] > 0 && Number.isFinite(est[t])) return Math.min(1000, Math.max(1, Math.ceil(est[t])));
      return null;
    };
    const fast = pick('1', '2', '3') || 10;
    const normal = Math.min(fast, pick('6', '4', '3') || fast);
    const slow = Math.min(normal, pick('144', '72', '25', '12') || normal);
    return { fast, normal, slow };
  }

  // Broadcasts to every server we know, so one censoring or broken server cannot
  // stop a payment. Succeeds if any server accepts it.
  async broadcast(hex, expectedTxid) {
    const errors = [];
    let ok = false;
    for (const base of this.servers) {
      try {
        const res = await this._fetchOne(base, '/tx', { method: 'POST', body: hex, headers: { 'content-type': 'text/plain' } });
        const text = (await res.text()).trim();
        if (res.ok) {
          if (text !== expectedTxid) throw new Error('server returned an unexpected transaction id');
          ok = true;
        } else errors.push(text.slice(0, 300));
      } catch (e) { errors.push(e.message); }
    }
    if (!ok) throw new Error('The network rejected the transaction: ' + errors.join(' | '));
    return expectedTxid;
  }
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
