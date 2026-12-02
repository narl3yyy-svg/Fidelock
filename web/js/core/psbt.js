// Partially Signed Bitcoin Transactions (BIP174, version 0), used to sign cold vault
// payments on a computer that is never online. No dependencies.
//
// Fidelock writes, per input: the coin being spent (WITNESS_UTXO) and the key that owns
// it (BIP32_DERIVATION); per output: the key, when the output goes back to this wallet.
// The signer adds FINAL_SCRIPTWITNESS. Key origins use the fingerprint of the *account*
// key (m/84'/coin'/0') and the path below it (chain/index), because the online computer
// only knows the vault's account public key.

import { concat, u32le, u64le, bytesToHex, hexToBytes, fromBase64, toBase64 } from './bytes.js';
import { varint, serialize, txid as txidOf, vsizeOf } from './tx.js';

const MAGIC = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff); // "psbt" 0xff
const GLOBAL_UNSIGNED_TX = 0x00;
const IN_WITNESS_UTXO = 0x01;
const IN_BIP32_DERIVATION = 0x06;
const IN_FINAL_SCRIPTWITNESS = 0x08;
const OUT_BIP32_DERIVATION = 0x02;
const MAX_SIZE = 1_000_000;

function bad(msg) { return new Error('This is not a valid payment file (' + msg + ').'); }

class Reader {
  constructor(b) { this.b = b; this.o = 0; }
  need(n) { if (this.o + n > this.b.length) throw bad('it ends too early'); }
  byte() { this.need(1); return this.b[this.o++]; }
  bytes(n) { this.need(n); const r = this.b.subarray(this.o, this.o + n); this.o += n; return r; }
  u32() { const v = new DataView(this.b.buffer, this.b.byteOffset + this.o, 4).getUint32(0, true); this.bytes(4); return v; }
  u64() {
    this.need(8);
    const dv = new DataView(this.b.buffer, this.b.byteOffset + this.o, 8);
    const lo = dv.getUint32(0, true), hi = dv.getUint32(4, true);
    this.o += 8;
    if (hi > 0x1fffff) throw bad('an amount is too large');
    return hi * 0x100000000 + lo;
  }
  varint() {
    const n = this.byte();
    if (n < 0xfd) return n;
    if (n === 0xfd) { const v = this.b[this.o] | (this.b[this.o + 1] << 8); this.bytes(2); return v; }
    if (n === 0xfe) return this.u32();
    throw bad('a length is too large');
  }
  varbytes() { return this.bytes(this.varint()); }
  get done() { return this.o === this.b.length; }
}

// Parses an unsigned transaction (no scripts, no witness), as BIP174 requires.
function parseUnsignedTx(bytes) {
  const r = new Reader(bytes);
  const version = r.u32();
  const nIn = r.varint();
  if (nIn === 0) throw bad('the transaction has no inputs (or has witness data)');
  const inputs = [];
  for (let i = 0; i < nIn; i++) {
    const txid = bytesToHex(r.bytes(32).slice().reverse());
    const vout = r.u32();
    if (r.varbytes().length) throw bad('an input already has a script');
    inputs.push({ txid, vout, sequence: r.u32() });
  }
  const nOut = r.varint();
  if (nOut === 0) throw bad('the transaction has no outputs');
  const outputs = [];
  for (let i = 0; i < nOut; i++) {
    const value = r.u64();
    outputs.push({ value, script: r.varbytes().slice() });
  }
  const locktime = r.u32();
  if (!r.done) throw bad('extra data after the transaction');
  return { version, inputs, outputs, locktime };
}

// Allowed key sizes for the field types BIP174 (version 0) defines, per map.
const KEY_SIZES = {
  global: { 0x00: [1], 0x01: [79], 0xfb: [1] },
  input: { 0x00: [1], 0x01: [1], 0x02: [34, 66], 0x03: [1], 0x04: [1], 0x05: [1], 0x06: [34, 66], 0x07: [1], 0x08: [1] },
  output: { 0x00: [1], 0x01: [1], 0x02: [34, 66] },
};

function readMap(r, scope) {
  const entries = [];
  const seen = new Set();
  for (;;) {
    const key = r.varbytes();
    if (key.length === 0) return entries;
    const sizes = KEY_SIZES[scope][key[0]];
    if (sizes && !sizes.includes(key.length)) throw bad('a field has the wrong size');
    const id = bytesToHex(key);
    if (seen.has(id)) throw bad('a field appears twice');
    seen.add(id);
    entries.push([key.slice(), r.varbytes().slice()]);
  }
}

function readDerivation(key, value) {
  if (value.length < 4 || (value.length - 4) % 4) throw bad('a key origin is malformed');
  const path = [];
  for (let o = 4; o < value.length; o += 4) path.push(new DataView(value.buffer, value.byteOffset + o, 4).getUint32(0, true));
  return { pubkey: key.slice(1), fingerprint: value.slice(0, 4), path };
}

function readWitness(value) {
  const r = new Reader(value);
  const items = [];
  const n = r.varint();
  for (let i = 0; i < n; i++) items.push(r.varbytes().slice());
  if (!r.done) throw bad('a signature is malformed');
  return items;
}

// Accepts a binary .psbt file, or the same as base64 text.
export function decodePsbt(data) {
  // Always a private copy: never change the caller's bytes (a Node Buffer's slice() is not a copy).
  let b = Uint8Array.from(data);
  if (b.length > MAX_SIZE) throw bad('it is too large');
  const head = String.fromCharCode(...b.subarray(0, 7));
  if (head === 'cHNidP8') b = fromBase64(new TextDecoder().decode(b).trim());
  if (b.length < 5 || !MAGIC.every((x, i) => b[i] === x)) throw new Error('This is not a payment file (.psbt).');
  const r = new Reader(b);
  r.bytes(5);
  const globals = readMap(r, 'global');
  const txEntry = globals.find(([k]) => k.length === 1 && k[0] === GLOBAL_UNSIGNED_TX);
  if (!txEntry) throw bad('the transaction is missing');
  const tx = parseUnsignedTx(txEntry[1]);
  const inputs = tx.inputs.map(() => {
    const m = readMap(r, 'input');
    const inp = { utxo: null, derivations: [], finalWitness: null, unknown: [] };
    for (const [k, v] of m) {
      if (k[0] === IN_WITNESS_UTXO && k.length === 1) {
        const vr = new Reader(v);
        const value = vr.u64();
        const script = vr.varbytes().slice();
        if (!vr.done) throw bad('a coin is malformed');
        inp.utxo = { value, script };
      } else if (k[0] === IN_BIP32_DERIVATION) inp.derivations.push(readDerivation(k, v));
      else if (k[0] === IN_FINAL_SCRIPTWITNESS && k.length === 1) inp.finalWitness = readWitness(v);
      else inp.unknown.push([k, v]);
    }
    return inp;
  });
  const outputs = tx.outputs.map(() => {
    const m = readMap(r, 'output');
    const out = { derivations: [], unknown: [] };
    for (const [k, v] of m) {
      if (k[0] === OUT_BIP32_DERIVATION) out.derivations.push(readDerivation(k, v));
      else out.unknown.push([k, v]);
    }
    return out;
  });
  if (!r.done) throw bad('extra data at the end');
  return { tx, inputs, outputs, globalUnknown: globals.filter(([k]) => !(k.length === 1 && k[0] === GLOBAL_UNSIGNED_TX)) };
}

const entry = (key, value) => concat(varint(key.length), key, varint(value.length), value);
const derivationEntry = (type, d) => entry(concat(Uint8Array.of(type), d.pubkey), concat(d.fingerprint, ...d.path.map(u32le)));

export function encodePsbt(p) {
  if (p.inputs.length !== p.tx.inputs.length || p.outputs.length !== p.tx.outputs.length) throw new Error('internal error: payment file shape');
  const unsigned = serialize({ version: p.tx.version, locktime: p.tx.locktime, outputs: p.tx.outputs,
    inputs: p.tx.inputs.map((i) => ({ txid: i.txid, vout: i.vout, sequence: i.sequence })) }, false);
  const parts = [MAGIC, entry(Uint8Array.of(GLOBAL_UNSIGNED_TX), unsigned), ...(p.globalUnknown || []).map(([k, v]) => entry(k, v)), Uint8Array.of(0)];
  for (const inp of p.inputs) {
    if (inp.utxo) parts.push(entry(Uint8Array.of(IN_WITNESS_UTXO), concat(u64le(inp.utxo.value), varint(inp.utxo.script.length), inp.utxo.script)));
    for (const d of inp.derivations) parts.push(derivationEntry(IN_BIP32_DERIVATION, d));
    if (inp.finalWitness) parts.push(entry(Uint8Array.of(IN_FINAL_SCRIPTWITNESS), concat(varint(inp.finalWitness.length), ...inp.finalWitness.map((w) => concat(varint(w.length), w)))));
    for (const [k, v] of inp.unknown || []) parts.push(entry(k, v));
    parts.push(Uint8Array.of(0));
  }
  for (const out of p.outputs) {
    for (const d of out.derivations) parts.push(derivationEntry(OUT_BIP32_DERIVATION, d));
    for (const [k, v] of out.unknown || []) parts.push(entry(k, v));
    parts.push(Uint8Array.of(0));
  }
  return concat(...parts);
}

export const psbtToBase64 = (p) => toBase64(encodePsbt(p));
export const isSigned = (p) => p.inputs.every((i) => i.finalWitness && i.finalWitness.length);

// The transaction id (the same before and after signing for SegWit payments).
export function psbtTxid(p) { return txidOf({ ...p.tx, inputs: p.tx.inputs.map((i) => ({ ...i })) }); }

// The finished transaction from a fully signed payment file.
export function extractTransaction(p) {
  if (!isSigned(p)) throw new Error('This payment file is not signed yet. Sign it on your offline computer first.');
  const tx = { ...p.tx, inputs: p.tx.inputs.map((i, n) => ({ ...i, value: p.inputs[n].utxo && p.inputs[n].utxo.value, witness: p.inputs[n].finalWitness })) };
  return { tx, hex: bytesToHex(serialize(tx, true)), txid: txidOf(tx), vsize: vsizeOf(tx) };
}

export { hexToBytes };
