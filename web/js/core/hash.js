// SHA-256, SHA-512, RIPEMD-160, HMAC and PBKDF2. No dependencies.
// Round constants are computed from their definitions (fractional parts of
// square and cube roots of primes) instead of being typed in, so a typo is impossible.

import { concat } from './bytes.js';

function primes(n) {
  const out = [];
  for (let c = 2; out.length < n; c++) {
    if (out.every((p) => c % p !== 0)) out.push(c);
  }
  return out;
}
function iroot(x, k) { // floor(x^(1/k)) for BigInt x >= 0
  if (x < 2n) return x;
  let r = 1n << BigInt(Math.ceil(x.toString(2).length / k) + 1);
  for (;;) {
    const next = ((BigInt(k) - 1n) * r + x / r ** (BigInt(k) - 1n)) / BigInt(k);
    if (next >= r) break;
    r = next;
  }
  while (r ** BigInt(k) > x) r -= 1n;
  while ((r + 1n) ** BigInt(k) <= x) r += 1n;
  return r;
}
function fracRoot(p, k, bits) { // first `bits` bits of the fractional part of p^(1/k)
  const v = iroot(BigInt(p) << BigInt(bits * k), k);
  return v & ((1n << BigInt(bits)) - 1n);
}

const P80 = primes(80);
const K256 = new Uint32Array(P80.slice(0, 64).map((p) => Number(fracRoot(p, 3, 32))));
const H256 = new Uint32Array(P80.slice(0, 8).map((p) => Number(fracRoot(p, 2, 32))));
const K512 = P80.map((p) => fracRoot(p, 3, 64));
const H512 = P80.slice(0, 8).map((p) => fracRoot(p, 2, 64));

function pad(msg, blockLen, lenBytes) {
  const bitLen = BigInt(msg.length) * 8n;
  const total = Math.ceil((msg.length + 1 + lenBytes) / blockLen) * blockLen;
  const out = new Uint8Array(total);
  out.set(msg);
  out[msg.length] = 0x80;
  for (let i = 0; i < lenBytes; i++) {
    out[total - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
  }
  return out;
}

export function sha256(msg) {
  const m = pad(msg, 64, 8);
  const h = Uint32Array.from(H256);
  const w = new Uint32Array(64);
  const dv = new DataView(m.buffer);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < m.length; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], false);
  return out;
}

// SHA-512 on pairs of 32-bit halves (hi, lo): no BigInt and no allocation per round,
// which matters because every BIP32 key derivation runs HMAC-SHA512.
const K512H = new Int32Array(K512.map((k) => Number(k >> 32n) | 0));
const K512L = new Int32Array(K512.map((k) => Number(k & 0xffffffffn) | 0));
const H512H = new Int32Array(H512.map((k) => Number(k >> 32n) | 0));
const H512L = new Int32Array(H512.map((k) => Number(k & 0xffffffffn) | 0));
const WH = new Int32Array(80), WL = new Int32Array(80);
const TWO32 = 0x100000000;

export function sha512(msg) {
  const m = pad(msg, 128, 16);
  const H = H512H.slice(), L = H512L.slice();
  for (let off = 0; off < m.length; off += 128) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 8;
      WH[i] = (m[j] << 24) | (m[j + 1] << 16) | (m[j + 2] << 8) | m[j + 3];
      WL[i] = (m[j + 4] << 24) | (m[j + 5] << 16) | (m[j + 6] << 8) | m[j + 7];
    }
    for (let i = 16; i < 80; i++) {
      let xh = WH[i - 15], xl = WL[i - 15];
      // s0 = rotr 1 ^ rotr 8 ^ shr 7
      const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
      xh = WH[i - 2]; xl = WL[i - 2];
      // s1 = rotr 19 ^ rotr 61 ^ shr 6
      const s1h = ((xh >>> 19) | (xl << 13)) ^ ((xl >>> 29) | (xh << 3)) ^ (xh >>> 6);
      const s1l = ((xl >>> 19) | (xh << 13)) ^ ((xh >>> 29) | (xl << 3)) ^ ((xl >>> 6) | (xh << 26));
      const lo = (WL[i - 16] >>> 0) + (s0l >>> 0) + (WL[i - 7] >>> 0) + (s1l >>> 0);
      WH[i] = (WH[i - 16] + s0h + WH[i - 7] + s1h + ((lo / TWO32) | 0)) | 0;
      WL[i] = lo | 0;
    }
    let ah = H[0], bh = H[1], ch = H[2], dh = H[3], eh = H[4], fh = H[5], gh = H[6], hh = H[7];
    let al = L[0], bl = L[1], cl = L[2], dl = L[3], el = L[4], fl = L[5], gl = L[6], hl = L[7];
    for (let i = 0; i < 80; i++) {
      // S1 = rotr 14 ^ rotr 18 ^ rotr 41
      const S1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const S1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      const chH = (eh & fh) ^ (~eh & gh), chL = (el & fl) ^ (~el & gl);
      const lo1 = (hl >>> 0) + (S1l >>> 0) + (chL >>> 0) + (K512L[i] >>> 0) + (WL[i] >>> 0);
      const t1h = (hh + S1h + chH + K512H[i] + WH[i] + ((lo1 / TWO32) | 0)) | 0, t1l = lo1 | 0;
      // S0 = rotr 28 ^ rotr 34 ^ rotr 39
      const S0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const S0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      const majH = (ah & bh) ^ (ah & ch) ^ (bh & ch), majL = (al & bl) ^ (al & cl) ^ (bl & cl);
      const lo2 = (S0l >>> 0) + (majL >>> 0);
      const t2h = (S0h + majH + ((lo2 / TWO32) | 0)) | 0, t2l = lo2 | 0;
      hh = gh; hl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      const lo3 = (dl >>> 0) + (t1l >>> 0);
      eh = (dh + t1h + ((lo3 / TWO32) | 0)) | 0; el = lo3 | 0;
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      const lo4 = (t1l >>> 0) + (t2l >>> 0);
      ah = (t1h + t2h + ((lo4 / TWO32) | 0)) | 0; al = lo4 | 0;
    }
    const sh = [ah, bh, ch, dh, eh, fh, gh, hh], sl = [al, bl, cl, dl, el, fl, gl, hl];
    for (let i = 0; i < 8; i++) {
      const lo = (L[i] >>> 0) + (sl[i] >>> 0);
      H[i] = (H[i] + sh[i] + ((lo / TWO32) | 0)) | 0;
      L[i] = lo | 0;
    }
  }
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) { ov.setInt32(i * 8, H[i], false); ov.setInt32(i * 8 + 4, L[i], false); }
  return out;
}

// RIPEMD-160
const RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
const RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
const SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
const SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
function rf(j, x, y, z) {
  switch (j) {
    case 0: return x ^ y ^ z;
    case 1: return (x & y) | (~x & z);
    case 2: return (x | ~y) ^ z;
    case 3: return (x & z) | (y & ~z);
    default: return x ^ (y | ~z);
  }
}
export function ripemd160(msg) {
  // Same padding as SHA but the length is little-endian.
  const bitLen = BigInt(msg.length) * 8n;
  const total = Math.ceil((msg.length + 9) / 64) * 64;
  const m = new Uint8Array(total);
  m.set(msg);
  m[msg.length] = 0x80;
  for (let i = 0; i < 8; i++) m[total - 8 + i] = Number((bitLen >> BigInt(8 * i)) & 0xffn);
  const dv = new DataView(m.buffer);
  const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;
  const X = new Uint32Array(16);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) X[i] = dv.getUint32(off + i * 4, true);
    let [al, bl, cl, dl, el] = h;
    let [ar, br, cr, dr, er] = h;
    for (let j = 0; j < 80; j++) {
      const rnd = j >> 4;
      let t = (rotl((al + rf(rnd, bl, cl, dl) + X[RL[j]] + KL[rnd]) >>> 0, SL[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      t = (rotl((ar + rf(4 - rnd, br, cr, dr) + X[RR[j]] + KR[rnd]) >>> 0, SR[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }
    const t = (h[1] + cl + dr) >>> 0;
    h[1] = (h[2] + dl + er) >>> 0;
    h[2] = (h[3] + el + ar) >>> 0;
    h[3] = (h[4] + al + br) >>> 0;
    h[4] = (h[0] + bl + cr) >>> 0;
    h[0] = t;
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 5; i++) ov.setUint32(i * 4, h[i], true);
  return out;
}

export const hash160 = (b) => ripemd160(sha256(b));
export const sha256d = (b) => sha256(sha256(b));

function hmac(hash, blockLen, key, msg) {
  let k = key.length > blockLen ? hash(key) : key;
  const kp = new Uint8Array(blockLen);
  kp.set(k);
  const ipad = kp.map((b) => b ^ 0x36);
  const opad = kp.map((b) => b ^ 0x5c);
  return hash(concat(opad, hash(concat(ipad, msg))));
}
export const hmacSha256 = (key, msg) => hmac(sha256, 64, key, msg);
export const hmacSha512 = (key, msg) => hmac(sha512, 128, key, msg);

// PBKDF2-HMAC-SHA512 through WebCrypto (native speed in browsers and Node).
export async function pbkdf2Sha512(password, salt, iterations, length) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) throw new Error('WebCrypto is not available. Open Fidelock over https:// or from localhost.');
  const key = await subtle.importKey('raw', password, 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-512', salt, iterations }, key, length * 8);
  return new Uint8Array(bits);
}
