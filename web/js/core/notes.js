// Private payment notes and the history export (CSV). No dependencies.
//
// Notes are never sent anywhere. They are kept with the app's settings, sealed with
// XChaCha20-Poly1305 under a key derived from the live wallet's secret, so the settings
// file alone reveals nothing. Each wallet's notes are sealed separately (by wallet id).

import { hmacSha256 } from './hash.js';
import { xchacha20poly1305Seal, xchacha20poly1305Open } from './chacha.js';
import { utf8, fromUtf8, randomBytes, toBase64, fromBase64, wipe } from './bytes.js';

export const MAX_NOTE = 200;
const notesKey = (liveSeed) => hmacSha256(liveSeed, utf8('fidelock-notes-v1'));
const aad = (walletId) => utf8('fidelock:notes:1:' + walletId);
const TXID = /^[0-9a-f]{64}$/;

// A note as stored: one line, no control characters, at most MAX_NOTE characters.
export function cleanNote(text) {
  return String(text || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_NOTE);
}

// Opens the sealed notes of one wallet. Returns {} when there are none, and also when
// they cannot be opened (damaged): notes are a convenience, never a reason to stop.
export function openNotes(box, liveSeed, walletId) {
  if (!box || box.v !== 1) return {};
  const key = notesKey(liveSeed);
  try {
    const obj = JSON.parse(fromUtf8(xchacha20poly1305Open(key, fromBase64(box.nonce), fromBase64(box.data), aad(walletId))));
    const out = {};
    for (const [txid, note] of Object.entries(obj)) if (TXID.test(txid) && typeof note === 'string' && note) out[txid] = cleanNote(note);
    return out;
  } catch { return {}; } finally { wipe(key); }
}

export function sealNotes(notes, liveSeed, walletId) {
  const key = notesKey(liveSeed);
  try {
    const nonce = randomBytes(24);
    const data = xchacha20poly1305Seal(key, nonce, utf8(JSON.stringify(notes)), aad(walletId));
    return { v: 1, nonce: toBase64(nonce), data: toBase64(data) };
  } finally { wipe(key); }
}

// ---------- history export ----------
// Exact BTC text from sats (no floating point): -0.00012345
export function btcText(sats) {
  const neg = sats < 0, a = Math.abs(sats);
  return (neg ? '-' : '') + Math.floor(a / 1e8) + '.' + String(a % 1e8).padStart(8, '0');
}

const KIND = { received: 'Received', sent: 'Sent', 'to-vault': 'Moved to cold vault', 'to-live': 'Moved to live wallet', self: 'Cancelled (returned)' };

// A spreadsheet cell: quoted, and a note that starts like a formula is made plain text.
function cell(v, text = false) {
  let s = String(v ?? '');
  if (text && /^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

// One row per payment, oldest first. Amount: what was received, sent to someone else or
// moved (fee not included); Fee: paid by this wallet; Change: the wallet's total change.
export function historyCsv(history, notes = {}) {
  const head = ['Date (UTC)', 'Status', 'Type', 'Account', 'Amount (BTC)', 'Fee (BTC)', 'Change in wallet (BTC)', 'Transaction ID', 'Note'];
  const rows = history.slice().sort((a, b) => a.time - b.time || a.txid.localeCompare(b.txid)).map((t) => {
    const change = t.live + t.vault;
    const outgoing = change < 0 || t.kind === 'to-vault' || t.kind === 'to-live';
    let amount;
    if (t.kind === 'received') amount = change;
    else if (t.kind === 'sent') amount = -(t.external || 0);
    else if (t.kind === 'to-vault') amount = t.vault;
    else if (t.kind === 'to-live') amount = t.live;
    else amount = 0;
    const account = t.kind === 'to-vault' ? 'Live → Cold vault' : t.kind === 'to-live' ? 'Cold vault → Live'
      : (t.kind === 'received' ? t.vault > 0 && t.live <= 0 : t.vault < 0) ? 'Cold vault' : 'Live';
    return [
      new Date(t.time * 1000).toISOString().replace('T', ' ').slice(0, 19), t.confirmed ? 'Confirmed' : 'Pending',
      KIND[t.kind] || t.kind, account, btcText(amount), outgoing && t.fee ? btcText(t.fee) : '', btcText(change), t.txid,
    ].map((v) => cell(v)).concat(cell(notes[t.txid] || '', true)).join(',');
  });
  return [head.map((v) => cell(v)).join(','), ...rows].join('\r\n') + '\r\n';
}
