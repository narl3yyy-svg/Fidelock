// Bitcoin network parameters and address handling.

import { concat } from './bytes.js';
import { hash160 } from './hash.js';
import { encodeSegwit, decodeSegwit, base58CheckDecode, base58CheckEncode } from './encoding.js';

export const NETWORKS = {
  mainnet: {
    name: 'mainnet', label: 'Bitcoin', hrp: 'bc', coinType: 0, p2pkh: 0x00, p2sh: 0x05,
    zpub: 0x04b24746, zprv: 0x04b2430c, lnPrefix: 'lnbc',
    servers: ['https://mempool.space/api', 'https://blockstream.info/api'],
    explorer: 'https://mempool.space',
  },
  testnet: {
    name: 'testnet', label: 'Testnet4', hrp: 'tb', coinType: 1, p2pkh: 0x6f, p2sh: 0xc4,
    zpub: 0x045f1cf6, zprv: 0x045f18bc, lnPrefix: 'lntb',
    servers: ['https://mempool.space/testnet4/api'],
    explorer: 'https://mempool.space/testnet4',
  },
  signet: {
    name: 'signet', label: 'Signet', hrp: 'tb', coinType: 1, p2pkh: 0x6f, p2sh: 0xc4,
    zpub: 0x045f1cf6, zprv: 0x045f18bc, lnPrefix: 'lntbs',
    servers: ['https://mempool.space/signet/api', 'https://blockstream.info/signet/api'],
    explorer: 'https://mempool.space/signet',
  },
};

export function getNetwork(name) {
  const n = NETWORKS[name];
  if (!n) throw new Error('unknown network ' + name);
  return n;
}

export function p2wpkhScript(pubkey) {
  return concat(Uint8Array.of(0x00, 0x14), hash160(pubkey));
}

export function p2wpkhAddress(pubkey, net) {
  return encodeSegwit(net.hrp, 0, hash160(pubkey));
}

// Turns any standard address into its output script.
// Returns { script, type } or throws with a message a person can act on.
export function addressToScript(address, net) {
  const a = address.trim();
  if (/^(bc|tb|bcrt)1/i.test(a)) {
    const { version, program } = decodeSegwit(net.hrp, a);
    const op = version === 0 ? 0x00 : 0x50 + version;
    const type = version === 0 ? (program.length === 20 ? 'p2wpkh' : 'p2wsh') : version === 1 && program.length === 32 ? 'p2tr' : 'witness';
    return { script: concat(Uint8Array.of(op, program.length), program), type };
  }
  let payload;
  try { payload = base58CheckDecode(a); } catch { throw new Error('This is not a valid Bitcoin address.'); }
  if (payload.length !== 21) throw new Error('This is not a valid Bitcoin address.');
  const ver = payload[0], h = payload.subarray(1);
  if (ver === net.p2pkh) return { script: concat(Uint8Array.of(0x76, 0xa9, 0x14), h, Uint8Array.of(0x88, 0xac)), type: 'p2pkh' };
  if (ver === net.p2sh) return { script: concat(Uint8Array.of(0xa9, 0x14), h, Uint8Array.of(0x87)), type: 'p2sh' };
  throw new Error('This address is for a different Bitcoin network.');
}

export function isValidAddress(address, net) {
  try { addressToScript(address, net); return true; } catch { return false; }
}

// The address for a standard output script, or null for any other script.
export function scriptToAddress(script, net) {
  const s = script;
  if (s.length >= 4 && s.length <= 42 && (s[0] === 0x00 || (s[0] >= 0x51 && s[0] <= 0x60)) && s[1] === s.length - 2 && s[1] >= 2 && s[1] <= 40) {
    const version = s[0] === 0 ? 0 : s[0] - 0x50;
    if (version === 0 && s[1] !== 20 && s[1] !== 32) return null;
    return encodeSegwit(net.hrp, version, s.subarray(2));
  }
  if (s.length === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac) return base58CheckEncode(concat(Uint8Array.of(net.p2pkh), s.subarray(3, 23)));
  if (s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87) return base58CheckEncode(concat(Uint8Array.of(net.p2sh), s.subarray(2, 22)));
  return null;
}
