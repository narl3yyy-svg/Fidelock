// Bech32 / Bech32m (BIP173, BIP350) and Base58Check. No dependencies.

import { concat, equalBytes } from './bytes.js';
import { sha256d } from './hash.js';

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
export const BECH32 = 1;
export const BECH32M = 0x2bc830a3;

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}
function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

export function bech32Encode(hrp, words, spec) {
  const values = hrpExpand(hrp).concat(words, [0, 0, 0, 0, 0, 0]);
  const mod = (polymod(values) ^ spec) >>> 0;
  let out = hrp + '1';
  for (const w of words) out += CHARSET[w];
  for (let i = 0; i < 6; i++) out += CHARSET[(mod >>> (5 * (5 - i))) & 31];
  return out;
}

// limit = 90 for addresses (BIP173); Lightning invoices have no practical limit.
export function bech32Decode(str, limit = 90) {
  if (str.length > limit) throw new Error('bech32 string too long');
  if (str !== str.toLowerCase() && str !== str.toUpperCase()) throw new Error('mixed case');
  const s = str.toLowerCase();
  const pos = s.lastIndexOf('1');
  if (pos < 1 || pos + 7 > s.length) throw new Error('invalid bech32 separator');
  const hrp = s.slice(0, pos);
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    if (c < 33 || c > 126) throw new Error('invalid bech32 prefix');
  }
  const words = [];
  for (const ch of s.slice(pos + 1)) {
    const v = CHARSET.indexOf(ch);
    if (v === -1) throw new Error('invalid bech32 character');
    words.push(v);
  }
  const chk = polymod(hrpExpand(hrp).concat(words));
  const spec = chk === BECH32 ? BECH32 : chk === BECH32M ? BECH32M : 0;
  if (!spec) throw new Error('invalid bech32 checksum');
  return { hrp, words: words.slice(0, -6), spec };
}

export function convertBits(data, from, to, pad) {
  let acc = 0, bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const v of data) {
    if (v < 0 || v >> from) throw new Error('invalid value');
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) { bits -= to; out.push((acc >> bits) & maxv); }
  }
  if (pad) {
    if (bits) out.push((acc << (to - bits)) & maxv);
  } else if (bits >= from || ((acc << (to - bits)) & maxv)) {
    throw new Error('invalid padding');
  }
  return out;
}

export function encodeSegwit(hrp, version, program) {
  const spec = version === 0 ? BECH32 : BECH32M;
  return bech32Encode(hrp, [version].concat(convertBits(program, 8, 5, true)), spec);
}

export function decodeSegwit(hrp, addr) {
  const d = bech32Decode(addr);
  if (d.hrp !== hrp) throw new Error('address is for a different network');
  if (d.words.length < 1) throw new Error('empty segwit data');
  const version = d.words[0];
  if (version > 16) throw new Error('invalid witness version');
  const program = Uint8Array.from(convertBits(d.words.slice(1), 5, 8, false));
  if (program.length < 2 || program.length > 40) throw new Error('invalid witness program length');
  if (version === 0 && program.length !== 20 && program.length !== 32) throw new Error('invalid v0 program length');
  if (version === 0 && d.spec !== BECH32) throw new Error('v0 address must use bech32');
  if (version !== 0 && d.spec !== BECH32M) throw new Error('v1+ address must use bech32m');
  return { version, program };
}

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58Encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; s = '1' + s; }
  return s;
}
export function base58Decode(str) {
  let n = 0n;
  for (const ch of str) {
    const v = B58.indexOf(ch);
    if (v === -1) throw new Error('invalid base58 character');
    n = n * 58n + BigInt(v);
  }
  const out = [];
  while (n > 0n) { out.unshift(Number(n & 0xffn)); n >>= 8n; }
  for (const ch of str) { if (ch !== '1') break; out.unshift(0); }
  return Uint8Array.from(out);
}
export function base58CheckEncode(payload) {
  return base58Encode(concat(payload, sha256d(payload).subarray(0, 4)));
}
export function base58CheckDecode(str) {
  const b = base58Decode(str);
  if (b.length < 5) throw new Error('base58 string too short');
  const payload = b.subarray(0, b.length - 4);
  if (!equalBytes(sha256d(payload).subarray(0, 4), b.subarray(b.length - 4))) throw new Error('invalid base58 checksum');
  return payload;
}
