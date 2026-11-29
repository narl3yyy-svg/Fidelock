// BIP32 hierarchical deterministic keys. No dependencies.

import { concat, utf8, u32le } from './bytes.js';
import { hmacSha512, hash160 } from './hash.js';
import { getPublicKey, privateAdd, publicAddTweak, isValidPrivateKey } from './secp256k1.js';
import { base58CheckEncode } from './encoding.js';

export const HARDENED = 0x80000000;

function u32be(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, false); return b; }

export function fromSeed(seed) {
  if (seed.length < 16 || seed.length > 64) throw new Error('seed must be 16 to 64 bytes');
  const I = hmacSha512(utf8('Bitcoin seed'), seed);
  const key = I.slice(0, 32);
  if (!isValidPrivateKey(key)) throw new Error('invalid master key');
  return { depth: 0, index: 0, parentFingerprint: new Uint8Array(4), chainCode: I.slice(32), privateKey: key, publicKey: getPublicKey(key) };
}

export function fromPublic(publicKey, chainCode) {
  return { depth: 0, index: 0, parentFingerprint: new Uint8Array(4), chainCode, privateKey: null, publicKey };
}

export const fingerprint = (node) => hash160(node.publicKey).slice(0, 4);

export function deriveChild(node, index) {
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error('invalid child index');
  const hardened = index >= HARDENED;
  let data;
  if (hardened) {
    if (!node.privateKey) throw new Error('cannot derive a hardened child from a public key');
    data = concat(Uint8Array.of(0), node.privateKey, u32be(index));
  } else {
    data = concat(node.publicKey, u32be(index));
  }
  const I = hmacSha512(node.chainCode, data);
  const IL = I.slice(0, 32), IR = I.slice(32);
  // An invalid IL has probability below 2^-127; BIP32 says to move to the next index.
  // We throw instead so a caller can never silently use a different index.
  let privateKey = null, publicKey;
  if (node.privateKey) {
    privateKey = privateAdd(node.privateKey, IL);
    publicKey = getPublicKey(privateKey);
  } else {
    publicKey = publicAddTweak(node.publicKey, IL);
  }
  return { depth: node.depth + 1, index, parentFingerprint: fingerprint(node), chainCode: IR, privateKey, publicKey };
}

export function derivePath(node, path) {
  const parts = path.split('/');
  if (parts[0] !== 'm') throw new Error('path must start with m');
  let n = node;
  for (const p of parts.slice(1)) {
    const hard = p.endsWith("'") || p.endsWith('h');
    const num = Number(hard ? p.slice(0, -1) : p);
    if (!Number.isInteger(num) || num < 0 || num >= HARDENED) throw new Error('invalid path component ' + p);
    n = deriveChild(n, hard ? num + HARDENED : num);
  }
  return n;
}

export function neuter(node) { return { ...node, privateKey: null }; }

export function serialize(node, version, priv) {
  const keyData = priv ? concat(Uint8Array.of(0), node.privateKey) : node.publicKey;
  return base58CheckEncode(concat(u32be(version), Uint8Array.of(node.depth), node.parentFingerprint, u32be(node.index), node.chainCode, keyData));
}

export { u32le };
