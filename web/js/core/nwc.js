// Lightning through Nostr Wallet Connect (NIP-47), with NIP-44 v2 and NIP-04
// encryption and BIP340-signed Nostr events. No dependencies.

import { concat, utf8, fromUtf8, hexToBytes, bytesToHex, randomBytes, toBase64, fromBase64, equalBytes } from './bytes.js';
import { sha256, hmacSha256, hkdfExtract, hkdfExpand } from './hash.js';
import { chacha20 } from './chacha.js';
import { schnorrSign, schnorrPublicKey, schnorrVerify, ecdhX, isValidPrivateKey } from './secp256k1.js';

// ---------- NIP-44 v2 ----------
export function nip44ConversationKey(priv, pubX) {
  return hkdfExtract(utf8('nip44-v2'), ecdhX(priv, pubX));
}

export function calcPaddedLen(len) {
  if (len <= 32) return 32;
  const nextPower = 1 << (32 - Math.clz32(len - 1));
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((len - 1) / chunk) + 1);
}

function messageKeys(convKey, nonce) {
  const k = hkdfExpand(convKey, nonce, 76);
  return { chachaKey: k.subarray(0, 32), chachaNonce: k.subarray(32, 44), hmacKey: k.subarray(44, 76) };
}

export function nip44Encrypt(plaintext, convKey, nonce = randomBytes(32)) {
  const pt = utf8(plaintext);
  if (pt.length < 1 || pt.length > 65535) throw new Error('invalid plaintext length');
  const padded = new Uint8Array(2 + calcPaddedLen(pt.length));
  padded[0] = pt.length >> 8; padded[1] = pt.length & 255;
  padded.set(pt, 2);
  const { chachaKey, chachaNonce, hmacKey } = messageKeys(convKey, nonce);
  const ct = chacha20(chachaKey, chachaNonce, 0, padded);
  const mac = hmacSha256(hmacKey, concat(nonce, ct));
  return toBase64(concat(Uint8Array.of(2), nonce, ct, mac));
}

export function nip44Decrypt(payload, convKey) {
  if (!payload || payload[0] === '#') throw new Error('unsupported encryption version');
  const d = fromBase64(payload);
  if (d.length < 99 || d[0] !== 2) throw new Error('unsupported encryption version');
  const nonce = d.subarray(1, 33), ct = d.subarray(33, d.length - 32), mac = d.subarray(d.length - 32);
  const { chachaKey, chachaNonce, hmacKey } = messageKeys(convKey, nonce);
  if (!equalBytes(hmacSha256(hmacKey, concat(nonce, ct)), mac)) throw new Error('invalid message authentication');
  const padded = chacha20(chachaKey, chachaNonce, 0, ct);
  const len = (padded[0] << 8) | padded[1];
  if (len < 1 || 2 + len > padded.length || padded.length !== 2 + calcPaddedLen(len)) throw new Error('invalid padding');
  return fromUtf8(padded.subarray(2, 2 + len));
}

// ---------- NIP-04 (older wallets) ----------
async function nip04Key(priv, pubX) {
  return globalThis.crypto.subtle.importKey('raw', ecdhX(priv, pubX), { name: 'AES-CBC' }, false, ['encrypt', 'decrypt']);
}
export async function nip04Encrypt(text, priv, pubX) {
  const iv = randomBytes(16);
  const ct = await globalThis.crypto.subtle.encrypt({ name: 'AES-CBC', iv }, await nip04Key(priv, pubX), utf8(text));
  return toBase64(new Uint8Array(ct)) + '?iv=' + toBase64(iv);
}
export async function nip04Decrypt(payload, priv, pubX) {
  const [ct, iv] = payload.split('?iv=');
  if (!ct || !iv) throw new Error('invalid nip04 payload');
  const pt = await globalThis.crypto.subtle.decrypt({ name: 'AES-CBC', iv: fromBase64(iv) }, await nip04Key(priv, pubX), fromBase64(ct));
  return fromUtf8(new Uint8Array(pt));
}

// ---------- Nostr events ----------
export function eventId(ev) {
  return bytesToHex(sha256(utf8(JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]))));
}
export function signEvent(ev, priv) {
  const out = { ...ev, pubkey: bytesToHex(schnorrPublicKey(priv)) };
  out.id = eventId(out);
  out.sig = bytesToHex(schnorrSign(hexToBytes(out.id), priv, randomBytes(32)));
  return out;
}
export function verifyEvent(ev) {
  try {
    if (eventId(ev) !== ev.id) return false;
    return schnorrVerify(hexToBytes(ev.sig), hexToBytes(ev.id), hexToBytes(ev.pubkey));
  } catch { return false; }
}

// ---------- NWC ----------
export function parseNwcUri(uri) {
  const s = uri.trim();
  const m = /^nostr\+walletconnect:\/\/([0-9a-fA-F]{64})\?(.+)$/.exec(s);
  if (!m) throw new Error('This is not a Nostr Wallet Connect link. It starts with nostr+walletconnect://');
  const params = new URLSearchParams(m[2]);
  const relays = params.getAll('relay').map((r) => r.trim()).filter((r) => /^wss?:\/\//.test(r));
  const secret = (params.get('secret') || '').trim();
  if (!relays.length) throw new Error('The connection link has no relay.');
  if (!/^[0-9a-fA-F]{64}$/.test(secret) || !isValidPrivateKey(hexToBytes(secret))) throw new Error('The connection link has an invalid secret.');
  return { walletPubkey: m[1].toLowerCase(), relays, secret: secret.toLowerCase(), lud16: params.get('lud16') || null };
}

export class NwcError extends Error {
  constructor(code, message) { super(message || code); this.code = code; }
}

export class NwcClient {
  constructor(uri) {
    this.conn = parseNwcUri(uri);
    this.priv = hexToBytes(this.conn.secret);
    this.pubkey = bytesToHex(schnorrPublicKey(this.priv));
    this.walletX = hexToBytes(this.conn.walletPubkey);
    this.convKey = nip44ConversationKey(this.priv, this.walletX);
    this.encryption = null;
    this.ws = null;
    this.relayIndex = 0;
    this.pending = new Map();
    this.subCounter = 0;
  }

  _open() {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) return Promise.resolve(this.ws);
    if (this._opening) return this._opening;
    this._opening = (async () => {
      let lastErr;
      for (let n = 0; n < this.conn.relays.length; n++) {
        const url = this.conn.relays[(this.relayIndex + n) % this.conn.relays.length];
        try {
          const ws = await new Promise((resolve, reject) => {
            const sock = new WebSocket(url);
            const t = setTimeout(() => { sock.close(); reject(new Error('timeout')); }, 10000);
            sock.onopen = () => { clearTimeout(t); resolve(sock); };
            sock.onerror = () => { clearTimeout(t); reject(new Error('could not connect to ' + url)); };
          });
          ws.onmessage = (m) => this._onMessage(m.data);
          ws.onclose = () => {
            if (this.ws === ws) this.ws = null;
            for (const p of this.pending.values()) p.reject(new Error('The Lightning relay closed the connection.'));
            this.pending.clear();
          };
          this.ws = ws;
          this.relayIndex = (this.relayIndex + n) % this.conn.relays.length;
          return ws;
        } catch (e) { lastErr = e; }
      }
      throw new Error('Could not reach the Lightning relay: ' + (lastErr && lastErr.message));
    })();
    const p = this._opening;
    p.then(() => { if (this._opening === p) this._opening = null; }, () => { if (this._opening === p) this._opening = null; });
    return p;
  }

  _onMessage(data) {
    let msg;
    try { msg = JSON.parse(data); } catch { return; }
    if (!Array.isArray(msg)) return;
    const [type, subId, payload] = msg;
    const p = this.pending.get(subId);
    if (!p) return;
    if (type === 'EVENT' && payload && verifyEvent(payload) && payload.pubkey === this.conn.walletPubkey) p.onEvent(payload);
    else if (type === 'EOSE' && p.onEose) p.onEose();
    else if (type === 'CLOSED') p.reject(new Error('The relay refused the request: ' + (payload || '')));
  }

  _subscribe(filter, onEvent, onEose, timeoutMs) {
    const subId = 'fl' + (++this.subCounter) + bytesToHex(randomBytes(4));
    return new Promise(async (resolve, reject) => {
      let ws;
      try { ws = await this._open(); } catch (e) { reject(e); return; }
      const done = (fn) => (v) => {
        clearTimeout(timer);
        this.pending.delete(subId);
        try { ws.send(JSON.stringify(['CLOSE', subId])); } catch { /* closed */ }
        fn(v);
      };
      const timer = setTimeout(() => done(reject)(new Error('The Lightning wallet did not answer in time.')), timeoutMs);
      const entry = { reject: done(reject), resolve: done(resolve), onEvent: (ev) => onEvent(ev, entry), onEose: onEose && (() => onEose(entry)) };
      this.pending.set(subId, entry);
      ws.send(JSON.stringify(['REQ', subId, filter]));
      entry.ws = ws;
    });
  }

  async _detectEncryption() {
    if (this.encryption) return this.encryption;
    let info = null;
    try {
      info = await this._subscribe({ kinds: [13194], authors: [this.conn.walletPubkey], limit: 1 },
        (ev, e) => e.resolve(ev), (e) => e.resolve(null), 8000);
    } catch { info = null; }
    let enc = 'nip04';
    if (info) {
      const tag = info.tags.find((t) => t[0] === 'encryption');
      if (tag && tag[1] && tag[1].split(' ').includes('nip44_v2')) enc = 'nip44_v2';
      this.methods = info.content.split(/[\s,]+/).filter(Boolean);
    }
    this.encryption = enc;
    return enc;
  }

  // Subscribes, then publishes the request, then waits for the signed reply.
  async call(method, params = {}, timeoutMs = 30000) {
    const enc = await this._detectEncryption();
    const body = JSON.stringify({ method, params });
    const content = enc === 'nip44_v2' ? nip44Encrypt(body, this.convKey) : await nip04Encrypt(body, this.priv, this.walletX);
    const tags = [['p', this.conn.walletPubkey]];
    if (enc === 'nip44_v2') tags.push(['encryption', 'nip44_v2']);
    const ev = signEvent({ kind: 23194, created_at: Math.floor(Date.now() / 1000), tags, content }, this.priv);
    const ws = await this._open();
    const waiting = this._subscribe({ kinds: [23195], authors: [this.conn.walletPubkey], '#e': [ev.id] },
      async (rev, entry) => {
        if (!rev.tags.some((t) => t[0] === 'e' && t[1] === ev.id)) return;
        try {
          const text = rev.content.includes('?iv=') ? await nip04Decrypt(rev.content, this.priv, this.walletX) : nip44Decrypt(rev.content, this.convKey);
          entry.resolve(JSON.parse(text));
        } catch (e) { entry.reject(new Error('Could not read the Lightning wallet reply: ' + e.message)); }
      }, null, timeoutMs);
    await new Promise((r) => setTimeout(r, 150));
    ws.send(JSON.stringify(['EVENT', ev]));
    const res = await waiting;
    if (res.error) throw new NwcError(res.error.code, res.error.message || res.error.code);
    if (res.result_type && res.result_type !== method) throw new Error('Unexpected reply from the Lightning wallet.');
    return res.result;
  }

  getInfo() { return this.call('get_info'); }
  async getBalance() { const r = await this.call('get_balance'); return Math.floor(Number(r.balance) / 1000); }
  makeInvoice(sats, description) { return this.call('make_invoice', { amount: sats * 1000, description: description || '' }); }
  payInvoice(invoice, amountSats) {
    const p = { invoice };
    if (amountSats) p.amount = amountSats * 1000;
    return this.call('pay_invoice', p, 90000);
  }
  async listTransactions(limit = 20) {
    const r = await this.call('list_transactions', { limit });
    return (r && r.transactions) || [];
  }
  close() { if (this.ws) this.ws.close(); this.ws = null; }
}
