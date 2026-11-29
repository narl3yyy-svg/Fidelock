// secp256k1: public keys, ECDSA (RFC 6979, low-S), BIP340 Schnorr and ECDH.
// No dependencies.

import { bytesToBigInt, bigIntToBytes, concat, equalBytes } from './bytes.js';
import { hmacSha256, taggedHash } from './hash.js';

export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

const mod = (a, m = P) => { const r = a % m; return r >= 0n ? r : r + m; };
function inv(a, m = P) {
  if (a === 0n) throw new Error('inverse of zero');
  let [lo, hi, x0, x1] = [mod(a, m), m, 1n, 0n];
  while (lo > 1n) {
    const q = hi / lo;
    [lo, hi] = [hi - q * lo, lo];
    [x0, x1] = [x1 - q * x0, x0];
  }
  return mod(x0, m);
}
function powMod(b, e, m) {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
  return r;
}

// Jacobian points [X, Y, Z]; Z = 0 is the point at infinity.
const INF = [0n, 1n, 0n];
const G = [GX, GY, 1n];

function dbl([X, Y, Z]) {
  if (Z === 0n || Y === 0n) return INF;
  const YY = mod(Y * Y);
  const S = mod(4n * X * YY);
  const M = mod(3n * X * X);
  const X3 = mod(M * M - 2n * S);
  const Y3 = mod(M * (S - X3) - 8n * YY * YY);
  const Z3 = mod(2n * Y * Z);
  return [X3, Y3, Z3];
}
function add(p1, p2) {
  const [X1, Y1, Z1] = p1;
  const [X2, Y2, Z2] = p2;
  if (Z1 === 0n) return p2;
  if (Z2 === 0n) return p1;
  const Z1Z1 = mod(Z1 * Z1), Z2Z2 = mod(Z2 * Z2);
  const U1 = mod(X1 * Z2Z2), U2 = mod(X2 * Z1Z1);
  const S1 = mod(Y1 * Z2 * Z2Z2), S2 = mod(Y2 * Z1 * Z1Z1);
  if (U1 === U2) return S1 === S2 ? dbl(p1) : INF;
  const H = mod(U2 - U1), R = mod(S2 - S1);
  const HH = mod(H * H), HHH = mod(H * HH);
  const V = mod(U1 * HH);
  const X3 = mod(R * R - HHH - 2n * V);
  const Y3 = mod(R * (V - X3) - S1 * HHH);
  const Z3 = mod(Z1 * Z2 * H);
  return [X3, Y3, Z3];
}
function mul(pt, k) {
  k = mod(k, N);
  let r = INF;
  let q = pt;
  while (k > 0n) {
    if (k & 1n) r = add(r, q);
    q = dbl(q);
    k >>= 1n;
  }
  return r;
}
function affine([X, Y, Z]) {
  if (Z === 0n) return null;
  const zi = inv(Z);
  const zi2 = mod(zi * zi);
  return [mod(X * zi2), mod(Y * zi2 * zi)];
}

function isOnCurve(x, y) { return mod(y * y - (x * x * x + 7n)) === 0n; }

function liftX(x) { // even-y point with this x
  if (x <= 0n || x >= P) throw new Error('invalid x coordinate');
  const c = mod(x * x * x + 7n);
  const y = powMod(c, (P + 1n) / 4n, P);
  if (mod(y * y) !== c) throw new Error('x is not on the curve');
  return [x, (y & 1n) === 0n ? y : P - y];
}

export function decodePoint(bytes) {
  if (bytes.length === 33 && (bytes[0] === 2 || bytes[0] === 3)) {
    const [x, y] = liftX(bytesToBigInt(bytes.subarray(1)));
    const odd = bytes[0] === 3;
    return [x, ((y & 1n) === 1n) === odd ? y : P - y];
  }
  if (bytes.length === 65 && bytes[0] === 4) {
    const x = bytesToBigInt(bytes.subarray(1, 33)), y = bytesToBigInt(bytes.subarray(33));
    if (x >= P || y >= P || !isOnCurve(x, y)) throw new Error('point is not on the curve');
    return [x, y];
  }
  throw new Error('invalid public key encoding');
}
export function encodePoint([x, y]) {
  return concat(Uint8Array.of((y & 1n) === 0n ? 2 : 3), bigIntToBytes(x, 32));
}

export function isValidPrivateKey(priv) {
  if (priv.length !== 32) return false;
  const d = bytesToBigInt(priv);
  return d > 0n && d < N;
}
function privToInt(priv) {
  if (!isValidPrivateKey(priv)) throw new Error('invalid private key');
  return bytesToBigInt(priv);
}

export function getPublicKey(priv) {
  return encodePoint(affine(mul(G, privToInt(priv))));
}

// BIP32 helpers
export function privateAdd(priv, tweak) {
  const t = bytesToBigInt(tweak);
  if (t >= N) throw new Error('tweak out of range');
  const r = mod(privToInt(priv) + t, N);
  if (r === 0n) throw new Error('derived key is zero');
  return bigIntToBytes(r, 32);
}
export function publicAddTweak(pub, tweak) {
  const t = bytesToBigInt(tweak);
  if (t >= N) throw new Error('tweak out of range');
  const [x, y] = decodePoint(pub);
  const r = affine(add([x, y, 1n], mul(G, t)));
  if (!r) throw new Error('derived key is the point at infinity');
  return encodePoint(r);
}

// ---------- ECDSA (RFC 6979 deterministic nonces, SHA-256) ----------
function* rfc6979(priv, hash) {
  const x = bigIntToBytes(privToInt(priv), 32);
  const h1 = bigIntToBytes(mod(bytesToBigInt(hash), N), 32);
  let V = new Uint8Array(32).fill(1);
  let K = new Uint8Array(32).fill(0);
  K = hmacSha256(K, concat(V, Uint8Array.of(0), x, h1));
  V = hmacSha256(K, V);
  K = hmacSha256(K, concat(V, Uint8Array.of(1), x, h1));
  V = hmacSha256(K, V);
  for (;;) {
    V = hmacSha256(K, V);
    const k = bytesToBigInt(V);
    if (k > 0n && k < N) yield k;
    K = hmacSha256(K, concat(V, Uint8Array.of(0)));
    V = hmacSha256(K, V);
  }
}

export function ecdsaSign(hash, priv) {
  if (hash.length !== 32) throw new Error('hash must be 32 bytes');
  const d = privToInt(priv);
  const z = bytesToBigInt(hash);
  for (const k of rfc6979(priv, hash)) {
    const R = affine(mul(G, k));
    const r = mod(R[0], N);
    if (r === 0n) continue;
    let s = mod(inv(k, N) * (z + r * d), N);
    if (s === 0n) continue;
    if (s > N / 2n) s = N - s; // low-S (BIP62 / BIP146)
    return { r, s };
  }
  throw new Error('unreachable');
}

export function ecdsaVerify(sig, hash, pub) {
  const { r, s } = sig;
  if (r <= 0n || r >= N || s <= 0n || s >= N) return false;
  let Q;
  try { Q = decodePoint(pub); } catch { return false; }
  const z = bytesToBigInt(hash);
  const w = inv(s, N);
  const R = affine(add(mul(G, mod(z * w, N)), mul([Q[0], Q[1], 1n], mod(r * w, N))));
  return R !== null && mod(R[0], N) === r;
}

function derInt(n) {
  let b = bigIntToBytes(n, 32);
  let i = 0;
  while (i < b.length - 1 && b[i] === 0 && b[i + 1] < 0x80) i++;
  b = b.subarray(i);
  if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
  return concat(Uint8Array.of(0x02, b.length), b);
}
export function signatureToDER({ r, s }) {
  const body = concat(derInt(r), derInt(s));
  return concat(Uint8Array.of(0x30, body.length), body);
}

// ---------- BIP340 Schnorr ----------
export function schnorrPublicKey(priv) {
  const pt = affine(mul(G, privToInt(priv)));
  return bigIntToBytes(pt[0], 32);
}

export function schnorrSign(msg, priv, auxRand) {
  if (auxRand.length !== 32) throw new Error('aux must be 32 bytes');
  const d0 = privToInt(priv);
  const Pt = affine(mul(G, d0));
  const d = (Pt[1] & 1n) === 0n ? d0 : N - d0;
  const px = bigIntToBytes(Pt[0], 32);
  const auxHash = taggedHash('BIP0340/aux', auxRand);
  const t = bigIntToBytes(d, 32).map((b, i) => b ^ auxHash[i]);
  const k0 = mod(bytesToBigInt(taggedHash('BIP0340/nonce', t, px, msg)), N);
  if (k0 === 0n) throw new Error('nonce is zero');
  const R = affine(mul(G, k0));
  const k = (R[1] & 1n) === 0n ? k0 : N - k0;
  const rx = bigIntToBytes(R[0], 32);
  const e = mod(bytesToBigInt(taggedHash('BIP0340/challenge', rx, px, msg)), N);
  const sig = concat(rx, bigIntToBytes(mod(k + e * d, N), 32));
  if (!schnorrVerify(sig, msg, px)) throw new Error('signature self-check failed');
  return sig;
}

export function schnorrVerify(sig, msg, pubX) {
  if (sig.length !== 64 || pubX.length !== 32) return false;
  let Pt;
  try { Pt = liftX(bytesToBigInt(pubX)); } catch { return false; }
  const r = bytesToBigInt(sig.subarray(0, 32));
  const s = bytesToBigInt(sig.subarray(32));
  if (r >= P || s >= N) return false;
  const e = mod(bytesToBigInt(taggedHash('BIP0340/challenge', sig.subarray(0, 32), pubX, msg)), N);
  const R = affine(add(mul(G, s), mul([Pt[0], Pt[1], 1n], N - e)));
  if (!R || (R[1] & 1n) !== 0n || R[0] !== r) return false;
  return true;
}

// ECDH: x coordinate of priv * pub. pub is a 32-byte x-only key or a SEC1 encoding.
export function ecdhX(priv, pub) {
  const pt = pub.length === 32 ? liftX(bytesToBigInt(pub)) : decodePoint(pub);
  const r = affine(mul([pt[0], pt[1], 1n], privToInt(priv)));
  if (!r) throw new Error('invalid shared point');
  return bigIntToBytes(r[0], 32);
}

export { equalBytes };
