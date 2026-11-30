// Lightning helpers: BOLT11 invoice decoding and Lightning addresses (LUD-16).
// No dependencies.

import { bech32Decode, convertBits } from './encoding.js';
import { bytesToHex, fromUtf8, formatBtc } from './bytes.js';

const PREFIXES = { bc: 'mainnet', tb: 'testnet', tbs: 'signet', bcrt: 'regtest' };

export function stripScheme(s) {
  return s.trim().replace(/^lightning:/i, '');
}

export function looksLikeInvoice(s) { return /^(lightning:)?ln(bcrt|tbs|tb|bc)[0-9a-z]*1[0-9a-z]+$/i.test(s.trim()); }
export function looksLikeLightningAddress(s) { return /^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i.test(s.trim()); }

function wordsToInt(words) { let n = 0; for (const w of words) n = n * 32 + w; return n; }

export function decodeInvoice(invoice) {
  const s = stripScheme(invoice).toLowerCase();
  const { hrp, words } = bech32Decode(s, Infinity);
  const m = /^ln(bcrt|tbs|tb|bc)(\d+)?([munp])?$/.exec(hrp);
  if (!m) throw new Error('This is not a Lightning invoice.');
  let amountMsat = null;
  if (m[2]) {
    const n = BigInt(m[2]);
    const mult = { m: 100000000n, u: 100000n, n: 100n, p: 1n }[m[3]];
    let msat;
    if (!m[3]) msat = n * 100000000000n;
    else if (m[3] === 'p') { if (n % 10n) throw new Error('Invalid invoice amount.'); msat = n / 10n; } else msat = n * mult;
    if (msat > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('Invoice amount is too large.');
    amountMsat = Number(msat);
  } else if (m[3]) throw new Error('Invalid invoice amount.');
  if (words.length < 7 + 104) throw new Error('This invoice is too short.');
  const timestamp = wordsToInt(words.slice(0, 7));
  const tagged = words.slice(7, words.length - 104);
  const out = { network: PREFIXES[m[1]], amountMsat, timestamp, expiry: 3600, description: '', paymentHash: null, descriptionHash: null, payee: null };
  for (let i = 0; i + 3 <= tagged.length;) {
    const type = tagged[i];
    const len = tagged[i + 1] * 32 + tagged[i + 2];
    const data = tagged.slice(i + 3, i + 3 + len);
    i += 3 + len;
    if (data.length !== len) throw new Error('This invoice is damaged.');
    const bytes = () => Uint8Array.from(convertBits(data, 5, 8, true)).subarray(0, Math.floor((len * 5) / 8));
    switch (type) {
      case 1: if (len === 52) out.paymentHash = bytesToHex(bytes()); break; // p
      case 13: try { out.description = fromUtf8(bytes()); } catch { out.description = ''; } break; // d
      case 23: if (len === 52) out.descriptionHash = bytesToHex(bytes()); break; // h
      case 6: out.expiry = wordsToInt(data); break; // x
      case 19: if (len === 53) out.payee = bytesToHex(bytes()); break; // n
      default: break;
    }
  }
  if (!out.paymentHash) throw new Error('This invoice has no payment hash.');
  out.expiresAt = timestamp + out.expiry;
  out.expired = Date.now() / 1000 > out.expiresAt;
  out.amountSats = amountMsat === null ? null : Math.floor(amountMsat / 1000);
  return out;
}

// Resolves a Lightning address (name@domain) to an invoice for `sats`.
export async function invoiceFromLightningAddress(address, sats, comment = '') {
  const [name, domain] = address.trim().toLowerCase().split('@');
  const meta = await getJSON(`https://${domain}/.well-known/lnurlp/${encodeURIComponent(name)}`);
  if (meta.status === 'ERROR') throw new Error(meta.reason || 'The Lightning address was refused.');
  if (meta.tag !== 'payRequest' || typeof meta.callback !== 'string') throw new Error('This Lightning address does not accept payments.');
  const msat = sats * 1000;
  if (msat < meta.minSendable || msat > meta.maxSendable) {
    throw new Error(`This address accepts ${formatBtc(Math.ceil(meta.minSendable / 1000))} to ${formatBtc(Math.floor(meta.maxSendable / 1000))}.`);
  }
  const cb = new URL(meta.callback);
  if (cb.protocol !== 'https:') throw new Error('The Lightning address uses an insecure callback.');
  cb.searchParams.set('amount', String(msat));
  if (comment && meta.commentAllowed) cb.searchParams.set('comment', comment.slice(0, meta.commentAllowed));
  const res = await getJSON(cb.toString());
  if (res.status === 'ERROR') throw new Error(res.reason || 'The Lightning address refused the payment.');
  const inv = decodeInvoice(res.pr);
  if (inv.amountMsat !== msat) throw new Error('The invoice from this address has the wrong amount. Payment stopped.');
  return res.pr;
}

async function getJSON(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 15000);
  try {
    const r = await fetch(url, { signal: ctl.signal, credentials: 'omit', referrerPolicy: 'no-referrer' });
    if (!r.ok) throw new Error(`The Lightning address server answered ${r.status}.`);
    return await r.json();
  } finally { clearTimeout(t); }
}
