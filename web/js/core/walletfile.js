// The .fidelock wallet file. Specified in docs/FORMAT.md. No dependencies.
//
// A wallet holds two independent seeds:
//   live  - everyday coins; opened with the wallet password.
//   vault - cold storage; opened only with the vault password AND the key file.
// The vault's public key (watch-only) sits inside the live section so balances and
// deposit addresses work without the key file. Nothing in the file ever changes after
// creation, so every backup copy stays valid forever.

import { concat, utf8, fromUtf8, bytesToHex, hexToBytes, randomBytes, toBase64, fromBase64, equalBytes, wipe } from './bytes.js';
import { sha256, hmacSha256, pbkdf2Sha512 } from './hash.js';
import { xchacha20poly1305Seal, xchacha20poly1305Open } from './chacha.js';
import { fromSeed, derivePath, neuter } from './bip32.js';
import { getNetwork } from './networks.js';

export const FORMAT = 'fidelock-wallet';
export const VERSION = 1;
export const DEFAULT_ITERATIONS = 600000;
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 20000000;
export const MIN_PASSWORD = 10;
const KEYFILE_HEADER = 'FIDELOCK KEYFILE v1';

export class WrongSecretError extends Error {}

export function accountPath(net) { return `m/84'/${net.coinType}'/0'`; }

function aad(file, section) { return utf8(`fidelock:${VERSION}:${file.network}:${file.id}:${section}`); }

async function passwordKey(password, kdf) {
  if (kdf.name !== 'pbkdf2-sha512') throw new Error('Unsupported key derivation in wallet file.');
  if (!Number.isInteger(kdf.iterations) || kdf.iterations < MIN_ITERATIONS || kdf.iterations > MAX_ITERATIONS) throw new Error('Invalid key derivation settings in wallet file.');
  return pbkdf2Sha512(utf8(password.normalize('NFC')), fromBase64(kdf.salt), kdf.iterations, 32);
}

function seal(key, file, section, obj) {
  const nonce = randomBytes(24);
  const data = xchacha20poly1305Seal(key, nonce, utf8(JSON.stringify(obj)), aad(file, section));
  return { cipher: 'xchacha20-poly1305', nonce: toBase64(nonce), data: toBase64(data) };
}
function open(key, file, section, box) {
  if (box.cipher !== 'xchacha20-poly1305') throw new Error('Unsupported cipher in wallet file.');
  let pt;
  try { pt = xchacha20poly1305Open(key, fromBase64(box.nonce), fromBase64(box.data), aad(file, section)); } catch {
    throw new WrongSecretError('decrypt');
  }
  return JSON.parse(fromUtf8(pt));
}

// ---------- key files ----------
export function makeKeyfile() {
  const raw = randomBytes(32);
  const text = `${KEYFILE_HEADER}\n${toBase64(raw)}\n` +
    'This file unlocks the cold vault of a Fidelock wallet. Keep it offline.\n' +
    'Losing it means the vault can never be opened. Keep at least two copies.\n';
  const material = keyfileMaterial(utf8(text));
  return { text, material };
}

// Any file can be a key file (for example an SSH private key). Fidelock's own key
// files are read by their encoded key, so line-ending changes do not break them.
export function keyfileMaterial(bytes) {
  if (bytes.length > 1024 * 1024) throw new Error('A key file must be smaller than 1 MiB.');
  let text = null;
  try { text = fromUtf8(bytes); } catch { /* binary file */ }
  if (text && text.startsWith(KEYFILE_HEADER)) {
    const line = text.split(/\r?\n/)[1] || '';
    const raw = fromBase64(line.trim());
    if (raw.length !== 32) throw new Error('This Fidelock key file is damaged.');
    return sha256(concat(utf8('fidelock-keyfile-v1:'), raw));
  }
  if (bytes.length < 32) throw new Error('This file is too small to be a key file. Use a Fidelock key file or an SSH private key.');
  return sha256(concat(utf8('fidelock-keyfile-v1:'), bytes));
}

// Public keys are made to be shared, so they can never protect a vault. Used when a
// new wallet is created (older wallets made with such a file still open normally).
const PUBLIC_KEY_PATTERNS = [
  /^(ssh-(rsa|dss|ed25519|ed448)|ecdsa-sha2-[a-z0-9-]+|sk-(ssh|ecdsa)-[^ ]+) AAAA/m,
  /-----BEGIN (SSH2 |RSA |EC )?PUBLIC KEY-----/,
  /-----BEGIN CERTIFICATE-----/,
  /-----BEGIN PGP PUBLIC KEY BLOCK-----/,
];
export function newKeyfileMaterial(bytes, name = '') {
  let text = null;
  try { text = fromUtf8(bytes); } catch { /* binary file */ }
  if (/\.(pub|crt|cer|asc)$/i.test(name) || (text && PUBLIC_KEY_PATTERNS.some((re) => re.test(text)))) {
    throw new Error('This is a public key. Public keys are meant to be shared, so they cannot protect your vault. Create a Fidelock key file, or use a private key file instead.');
  }
  return keyfileMaterial(bytes);
}

export const keyfileId = (material) => bytesToHex(sha256(concat(utf8('fidelock-keyfile-id:'), material))).slice(0, 8);

function vaultKey(passKey, material) {
  return hmacSha256(passKey, concat(utf8('fidelock-vault-v1:'), material));
}

// ---------- create ----------
export async function createWallet({ network, password, vaultPassword, keyfile, iterations = DEFAULT_ITERATIONS, label = '' }) {
  const net = getNetwork(network);
  if (password.length < MIN_PASSWORD || vaultPassword.length < MIN_PASSWORD) throw new Error(`Passwords must be at least ${MIN_PASSWORD} characters.`);
  const liveSeed = randomBytes(32);
  const vaultSeed = randomBytes(32);
  const vaultAccount = neuter(derivePath(fromSeed(vaultSeed), accountPath(net)));
  const file = {
    format: FORMAT, version: VERSION, network: net.name,
    id: bytesToHex(randomBytes(8)), created: Math.floor(Date.now() / 1000), label: String(label).slice(0, 64),
  };
  const liveKdf = { name: 'pbkdf2-sha512', iterations, salt: toBase64(randomBytes(16)) };
  const vaultKdf = { name: 'pbkdf2-sha512', iterations, salt: toBase64(randomBytes(16)) };
  const liveKey = await passwordKey(password, liveKdf);
  const vk = vaultKey(await passwordKey(vaultPassword, vaultKdf), keyfile);
  file.live = { kdf: liveKdf, ...seal(liveKey, file, 'live', {
    seed: bytesToHex(liveSeed),
    vault: { publicKey: bytesToHex(vaultAccount.publicKey), chainCode: bytesToHex(vaultAccount.chainCode) },
  }) };
  file.vault = { kdf: vaultKdf, keyfile: keyfileId(keyfile), ...seal(vk, file, 'vault', { seed: bytesToHex(vaultSeed) }) };
  wipe(liveSeed); wipe(vaultSeed); wipe(vk);
  // Prove the file opens before anyone relies on it.
  const check = await unlockLive(file, password);
  wipe(check.liveKey);
  const vcheck = await unlockVault(file, check, vaultPassword, keyfile);
  wipe(vcheck);
  return file;
}

// ---------- read ----------
export function parseWalletFile(text) {
  let f;
  try { f = typeof text === 'string' ? JSON.parse(text) : text; } catch { throw new Error('This is not a Fidelock wallet file.'); }
  if (!f || f.format !== FORMAT) throw new Error('This is not a Fidelock wallet file.');
  if (f.version !== VERSION) throw new Error('This wallet file needs a newer version of Fidelock.');
  getNetwork(f.network);
  if (!/^[0-9a-f]{16}$/.test(f.id) || !f.live || !f.vault || !f.live.kdf || !f.vault.kdf) throw new Error('This wallet file is damaged.');
  return f;
}

export function serializeWalletFile(file) { return JSON.stringify(file, null, 2) + '\n'; }

export async function unlockLive(file, password) {
  const liveKey = await passwordKey(password, file.live.kdf);
  let payload;
  try { payload = open(liveKey, file, 'live', file.live); } catch (e) {
    wipe(liveKey);
    if (e instanceof WrongSecretError) throw new WrongSecretError('Wrong password.');
    throw e;
  }
  const net = getNetwork(file.network);
  const liveSeed = hexToBytes(payload.seed);
  const vaultPub = { publicKey: hexToBytes(payload.vault.publicKey), chainCode: hexToBytes(payload.vault.chainCode) };
  return { net, liveSeed, vaultPub, liveKey };
}

// Returns the vault seed. Checks it matches the watch-only key stored in the live section.
export async function unlockVault(file, live, vaultPassword, keyfile) {
  if (keyfileId(keyfile) !== file.vault.keyfile) throw new WrongSecretError('This is not the key file for this wallet.');
  const vk = vaultKey(await passwordKey(vaultPassword, file.vault.kdf), keyfile);
  let payload;
  try { payload = open(vk, file, 'vault', file.vault); } catch (e) {
    if (e instanceof WrongSecretError) throw new WrongSecretError('Wrong vault password.');
    throw e;
  } finally { wipe(vk); }
  const seed = hexToBytes(payload.seed);
  const acct = derivePath(fromSeed(seed), accountPath(live.net));
  if (!equalBytes(acct.publicKey, live.vaultPub.publicKey) || !equalBytes(acct.chainCode, live.vaultPub.chainCode)) {
    wipe(seed);
    throw new Error('The vault does not match this wallet. The file may be damaged.');
  }
  return seed;
}

// ---------- encrypted preferences (Lightning connection, etc.) ----------
export function prefsKey(liveKey) { return hmacSha256(liveKey, utf8('fidelock-prefs-v1')); }
export function sealPrefs(liveKey, file, obj) { return seal(prefsKey(liveKey), file, 'prefs', obj); }
export function openPrefs(liveKey, file, box) { return open(prefsKey(liveKey), file, 'prefs', box); }
