// secp256k1: public keys and ECDSA signatures (RFC 6979, low-S).
// No dependencies.

import { bytesToBigInt, bigIntToBytes, concat, equalBytes, bytesToHex } from './bytes.js';
import { hmacSha256 } from './hash.js';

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
// Adds a point with Z = 1 ([x, y]) to a Jacobian point: fewer multiplications than add().
function addAffine(p1, [x2, y2]) {
  const [X1, Y1, Z1] = p1;
  if (Z1 === 0n) return [x2, y2, 1n];
  const Z1Z1 = mod(Z1 * Z1);
  const U2 = mod(x2 * Z1Z1), S2 = mod(y2 * Z1 * Z1Z1);
  if (X1 === U2) return Y1 === S2 ? dbl(p1) : INF;
  const H = mod(U2 - X1), R = mod(S2 - Y1);
  const HH = mod(H * H), HHH = mod(H * HH);
  const V = mod(X1 * HH);
  const X3 = mod(R * R - HHH - 2n * V);
  return [X3, mod(R * (V - X3) - Y1 * HHH), mod(Z1 * H)];
}

// Fixed-base multiplication by G, used for every public key, address and signature.
// A table of j * 16^i * G (i < 64, 1 <= j < 16) in affine form is built once, on first
// use; then k * G needs at most 64 mixed additions and no doublings, about 8 times
// less work and short-lived memory than double-and-add.
let G_TABLE = null;
function gTable() {
  if (G_TABLE) return G_TABLE;
  const pts = [];
  let base = G;
  for (let i = 0; i < 64; i++) {
    let acc = base;
    for (let j = 1; j < 16; j++) { pts.push(acc); acc = add(acc, base); }
    base = acc;
  }
  // One inversion for all 960 points (Montgomery's trick).
  const prefix = new Array(pts.length);
  let run = 1n;
  for (let i = 0; i < pts.length; i++) { prefix[i] = run; run = mod(run * pts[i][2]); }
  let invRun = inv(run);
  const table = new Array(pts.length);
  for (let i = pts.length - 1; i >= 0; i--) {
    const zi = mod(invRun * prefix[i]);
    invRun = mod(invRun * pts[i][2]);
    const zi2 = mod(zi * zi);
    table[i] = [mod(pts[i][0] * zi2), mod(pts[i][1] * zi2 * zi)];
  }
  G_TABLE = table;
  return table;
}
function mulG(k) {
  k = mod(k, N);
  const t = gTable();
  let r = INF;
  for (let i = 0; k > 0n; i++, k >>= 4n) {
    const nib = Number(k & 15n);
    if (nib) r = addAffine(r, t[i * 15 + nib - 1]);
  }
  return r;
}

// Public keys decoded recently. Every address of an account comes from the same chain key,
// so caching saves a square root per address. Public data only.
const decoded = new Map();
function decodeCached(bytes) {
  const id = bytesToHex(bytes);
  let pt = decoded.get(id);
  if (!pt) {
    pt = decodePoint(bytes);
    if (decoded.size >= 32) decoded.clear();
    decoded.set(id, pt);
  }
  return pt;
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
  return encodePoint(affine(mulG(privToInt(priv))));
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
  const r = affine(addAffine(mulG(t), decodeCached(pub)));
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
    const R = affine(mulG(k));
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
  try { Q = decodeCached(pub); } catch { return false; }
  const z = bytesToBigInt(hash);
  const w = inv(s, N);
  const R = affine(add(mulG(mod(z * w, N)), mul([Q[0], Q[1], 1n], mod(r * w, N))));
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

export { equalBytes };
