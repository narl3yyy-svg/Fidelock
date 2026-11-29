// ChaCha20 (RFC 8439), Poly1305, ChaCha20-Poly1305 and XChaCha20-Poly1305
// (draft-irtf-cfrg-xchacha). No dependencies.

import { concat, equalBytes, u64le } from './bytes.js';

const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function rounds(x) {
  const qr = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] ^= x[a]; x[d] = (x[d] << 16) | (x[d] >>> 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] ^= x[c]; x[b] = (x[b] << 12) | (x[b] >>> 20);
    x[a] = (x[a] + x[b]) >>> 0; x[d] ^= x[a]; x[d] = (x[d] << 8) | (x[d] >>> 24);
    x[c] = (x[c] + x[d]) >>> 0; x[b] ^= x[c]; x[b] = (x[b] << 7) | (x[b] >>> 25);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
}

function initState(key, counter, nonce12) {
  const kv = new DataView(key.buffer, key.byteOffset, 32);
  const nv = new DataView(nonce12.buffer, nonce12.byteOffset, 12);
  const s = new Uint32Array(16);
  s.set(SIGMA);
  for (let i = 0; i < 8; i++) s[4 + i] = kv.getUint32(i * 4, true);
  s[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) s[13 + i] = nv.getUint32(i * 4, true);
  return s;
}

export function chacha20Block(key, counter, nonce12) {
  const s = initState(key, counter, nonce12);
  const x = Uint32Array.from(s);
  rounds(x);
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) ov.setUint32(i * 4, (x[i] + s[i]) >>> 0, true);
  return out;
}

export function chacha20(key, nonce12, counter, data) {
  if (key.length !== 32 || nonce12.length !== 12) throw new Error('bad chacha20 key or nonce');
  if (data.length > (0x100000000 - counter) * 64) throw new Error('message too long');
  const out = new Uint8Array(data.length);
  for (let off = 0, c = counter; off < data.length; off += 64, c++) {
    const ks = chacha20Block(key, c, nonce12);
    const n = Math.min(64, data.length - off);
    for (let i = 0; i < n; i++) out[off + i] = data[off + i] ^ ks[i];
  }
  return out;
}

export function hchacha20(key, nonce16) {
  if (key.length !== 32 || nonce16.length !== 16) throw new Error('bad hchacha20 key or nonce');
  const kv = new DataView(key.buffer, key.byteOffset, 32);
  const nv = new DataView(nonce16.buffer, nonce16.byteOffset, 16);
  const x = new Uint32Array(16);
  x.set(SIGMA);
  for (let i = 0; i < 8; i++) x[4 + i] = kv.getUint32(i * 4, true);
  for (let i = 0; i < 4; i++) x[12 + i] = nv.getUint32(i * 4, true);
  rounds(x);
  const out = new Uint8Array(32);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) ov.setUint32(i * 4, x[i], true);
  for (let i = 0; i < 4; i++) ov.setUint32(16 + i * 4, x[12 + i], true);
  return out;
}

function leToBig(b) {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  return n;
}

export function poly1305(key, msg) {
  const r = leToBig(key.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leToBig(key.subarray(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const block = msg.subarray(off, Math.min(off + 16, msg.length));
    const n = leToBig(block) + (1n << BigInt(8 * block.length));
    acc = ((acc + n) * r) % p;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) { out[i] = Number(acc & 0xffn); acc >>= 8n; }
  return out;
}

const pad16 = (n) => new Uint8Array((16 - (n % 16)) % 16);

function macData(aad, ct) {
  return concat(aad, pad16(aad.length), ct, pad16(ct.length), u64le(aad.length), u64le(ct.length));
}

export function chacha20poly1305Seal(key, nonce12, plaintext, aad = new Uint8Array(0)) {
  const otk = chacha20Block(key, 0, nonce12).subarray(0, 32);
  const ct = chacha20(key, nonce12, 1, plaintext);
  return concat(ct, poly1305(otk, macData(aad, ct)));
}

export function chacha20poly1305Open(key, nonce12, sealed, aad = new Uint8Array(0)) {
  if (sealed.length < 16) throw new Error('ciphertext too short');
  const ct = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  const otk = chacha20Block(key, 0, nonce12).subarray(0, 32);
  if (!equalBytes(poly1305(otk, macData(aad, ct)), tag)) throw new Error('decryption failed');
  return chacha20(key, nonce12, 1, ct);
}

function xparams(key, nonce24) {
  if (nonce24.length !== 24) throw new Error('xchacha nonce must be 24 bytes');
  const sub = hchacha20(key, nonce24.subarray(0, 16));
  const n12 = concat(new Uint8Array(4), nonce24.subarray(16, 24));
  return [sub, n12];
}
export function xchacha20poly1305Seal(key, nonce24, plaintext, aad) {
  const [sub, n12] = xparams(key, nonce24);
  return chacha20poly1305Seal(sub, n12, plaintext, aad);
}
export function xchacha20poly1305Open(key, nonce24, sealed, aad) {
  const [sub, n12] = xparams(key, nonce24);
  return chacha20poly1305Open(sub, n12, sealed, aad);
}
