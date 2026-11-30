// Native SegWit (P2WPKH) transactions: coin selection, BIP143 signing, serialization.
// No dependencies.

import { concat, hexToBytes, bytesToHex, u32le, u64le, equalBytes, formatBtc } from './bytes.js';
import { sha256d, hash160 } from './hash.js';
import { ecdsaSign, ecdsaVerify, signatureToDER, getPublicKey } from './secp256k1.js';
import { p2wpkhScript } from './networks.js';

export const SEQUENCE_RBF = 0xfffffffd;
export const MIN_FEE_RATE = 0.1;    // sat/vB, the network's minimum relay rate
export const MAX_FEE_RATE = 1000;   // sat/vB, protects against typos
export const CHANGE_DUST = 546;     // below this, change is added to the fee
const DUST = { p2pkh: 546, p2sh: 540, p2wpkh: 294, p2wsh: 330, p2tr: 330, witness: 330 };

export function dustLimit(type) { return DUST[type] || 546; }

export function varint(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 255, n >> 8);
  if (n <= 0xffffffff) return concat(Uint8Array.of(0xfe), u32le(n));
  throw new Error('varint too large');
}

const reverseHex = (hex) => hexToBytes(hex).reverse();

function serializeOutputs(outputs) {
  return concat(...outputs.map((o) => concat(u64le(o.value), varint(o.script.length), o.script)));
}

export function serialize(tx, withWitness = true) {
  const parts = [u32le(tx.version)];
  const segwit = withWitness && tx.inputs.some((i) => i.witness && i.witness.length);
  if (segwit) parts.push(Uint8Array.of(0x00, 0x01));
  parts.push(varint(tx.inputs.length));
  for (const i of tx.inputs) {
    const ss = i.scriptSig || new Uint8Array(0);
    parts.push(reverseHex(i.txid), u32le(i.vout), varint(ss.length), ss, u32le(i.sequence));
  }
  parts.push(varint(tx.outputs.length), serializeOutputs(tx.outputs));
  if (segwit) {
    for (const i of tx.inputs) {
      const w = i.witness || [];
      parts.push(varint(w.length));
      for (const item of w) parts.push(varint(item.length), item);
    }
  }
  parts.push(u32le(tx.locktime));
  return concat(...parts);
}

export function txid(tx) { return bytesToHex(sha256d(serialize(tx, false)).reverse()); }

// BIP143 signature hash for a P2WPKH input with SIGHASH_ALL.
export function sighashSegwitV0(tx, index, scriptCode, value, hashType = 1) {
  const hashPrevouts = sha256d(concat(...tx.inputs.map((i) => concat(reverseHex(i.txid), u32le(i.vout)))));
  const hashSequence = sha256d(concat(...tx.inputs.map((i) => u32le(i.sequence))));
  const hashOutputs = sha256d(serializeOutputs(tx.outputs));
  const inp = tx.inputs[index];
  return sha256d(concat(
    u32le(tx.version), hashPrevouts, hashSequence,
    reverseHex(inp.txid), u32le(inp.vout),
    scriptCode, u64le(value), u32le(inp.sequence),
    hashOutputs, u32le(tx.locktime), u32le(hashType),
  ));
}

export function p2wpkhScriptCode(pubkey) {
  return concat(Uint8Array.of(0x19, 0x76, 0xa9, 0x14), hash160(pubkey), Uint8Array.of(0x88, 0xac));
}

// Exact upper bound of the virtual size for P2WPKH inputs (72-byte signatures).
export function estimateVsize(nInputs, outputScripts) {
  let base = 4 + varint(nInputs).length + nInputs * 41 + varint(outputScripts.length).length + 4;
  for (const s of outputScripts) base += 8 + varint(s.length).length + s.length;
  const witness = 2 + nInputs * (1 + 1 + 72 + 1 + 33);
  return Math.ceil((base * 4 + witness) / 4);
}

function checkAmount(v, what) {
  if (!Number.isSafeInteger(v) || v <= 0) throw new Error(`${what} must be above zero`);
}

// Chooses coins and builds an unsigned transaction.
// utxos: [{ txid, vout, value, confirmed, pubkey, path }]
// recipient: { script, type, value }   (value ignored with sendMax)
export function buildTransaction({ utxos, recipient, feeRate, changeScript, sendMax = false, locktime = 0 }) {
  if (!(feeRate >= MIN_FEE_RATE && feeRate <= MAX_FEE_RATE)) throw new Error(`Fee rate must be between ${MIN_FEE_RATE} and ${MAX_FEE_RATE} sat/vB.`);
  if (!utxos.length) throw new Error('There are no coins to spend.');
  for (const u of utxos) checkAmount(u.value, 'coin value');
  const dust = dustLimit(recipient.type);
  const sorted = utxos.slice().sort((a, b) => (b.confirmed - a.confirmed) || (b.value - a.value));

  let selected, outputs, fee;
  if (sendMax) {
    selected = sorted;
    const total = selected.reduce((s, u) => s + u.value, 0);
    fee = Math.ceil(estimateVsize(selected.length, [recipient.script]) * feeRate);
    const amount = total - fee;
    if (amount < dust) throw new Error('The balance is too small to cover the network fee.');
    outputs = [{ script: recipient.script, value: amount }];
  } else {
    checkAmount(recipient.value, 'Amount');
    if (recipient.value < dust) throw new Error(`The amount is below the network minimum of ${formatBtc(dust)}.`);
    selected = [];
    let total = 0;
    let done = false;
    for (const u of sorted) {
      selected.push(u);
      total += u.value;
      const feeChange = Math.ceil(estimateVsize(selected.length, [recipient.script, changeScript]) * feeRate);
      const feeNoChange = Math.ceil(estimateVsize(selected.length, [recipient.script]) * feeRate);
      const change = total - recipient.value - feeChange;
      if (change >= CHANGE_DUST) {
        outputs = [{ script: recipient.script, value: recipient.value }, { script: changeScript, value: change, change: true }];
        fee = feeChange;
        done = true;
        break;
      }
      if (total - recipient.value - feeNoChange >= 0) {
        outputs = [{ script: recipient.script, value: recipient.value }];
        fee = total - recipient.value; // the leftover below the change minimum goes to the fee
        done = true;
        break;
      }
    }
    if (!done) throw new Error('Not enough funds to cover the amount and the network fee.');
  }

  const inputs = selected.map((u) => ({ txid: u.txid, vout: u.vout, sequence: SEQUENCE_RBF, value: u.value, pubkey: u.pubkey, path: u.path }));
  const tx = { version: 2, inputs, outputs, locktime };
  const inTotal = inputs.reduce((s, i) => s + i.value, 0);
  const outTotal = outputs.reduce((s, o) => s + o.value, 0);
  if (inTotal - outTotal !== fee) throw new Error('internal error: fee mismatch');
  return { tx, fee, vsize: estimateVsize(inputs.length, outputs.map((o) => o.script)), amount: outputs[0].value };
}

// Signs every input. getPrivateKey(input) must return the 32-byte key for input.path.
export function signTransaction(tx, getPrivateKey) {
  tx.inputs.forEach((inp, idx) => {
    const priv = getPrivateKey(inp);
    const pub = getPublicKey(priv);
    if (!equalBytes(pub, inp.pubkey)) throw new Error('internal error: key does not match coin');
    const hash = sighashSegwitV0(tx, idx, p2wpkhScriptCode(pub), inp.value);
    const sig = ecdsaSign(hash, priv);
    if (!ecdsaVerify(sig, hash, pub)) throw new Error('internal error: signature check failed');
    inp.witness = [concat(signatureToDER(sig), Uint8Array.of(1)), pub];
    priv.fill(0);
  });
  // Independent re-check of every signature against the final transaction.
  tx.inputs.forEach((inp, idx) => {
    const hash = sighashSegwitV0(tx, idx, p2wpkhScriptCode(inp.pubkey), inp.value);
    if (!equalBytes(p2wpkhScript(inp.witness[1]), p2wpkhScript(inp.pubkey))) throw new Error('internal error: witness mismatch');
    if (!verifyDER(inp.witness[0], hash, inp.pubkey)) throw new Error('internal error: final signature check failed');
  });
  return { hex: bytesToHex(serialize(tx, true)), txid: txid(tx), vsize: vsizeOf(tx) };
}

export function vsizeOf(tx) {
  const base = serialize(tx, false).length;
  const full = serialize(tx, true).length;
  return Math.ceil((base * 3 + full) / 4);
}

function verifyDER(sigWithType, hash, pub) {
  const d = sigWithType;
  if (d[d.length - 1] !== 1 || d[0] !== 0x30 || d[1] !== d.length - 3) return false;
  let o = 2;
  const readInt = () => {
    if (d[o] !== 0x02) throw new Error('bad der');
    const len = d[o + 1];
    const v = d.subarray(o + 2, o + 2 + len);
    o += 2 + len;
    return BigInt('0x' + bytesToHex(v));
  };
  try {
    const r = readInt(), s = readInt();
    if (o !== d.length - 1) return false;
    return ecdsaVerify({ r, s }, hash, pub);
  } catch { return false; }
}
