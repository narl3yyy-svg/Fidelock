// Fidelock web app.

import { h, icon, toast, note, sheet, closeSheet, copyText, busy, seg } from './ui.js';
import { openStore, downloadFile, readFileBytes } from './storage.js';
import { wipe } from './core/bytes.js';
import { getNetwork, isValidAddress } from './core/networks.js';
import { Esplora } from './core/esplora.js';
import { Engine } from './core/engine.js';
import {
  createWallet, parseWalletFile, serializeWalletFile, unlockLive, unlockVault, makeKeyfile, keyfileMaterial, newKeyfileMaterial,
  WrongSecretError, MIN_PASSWORD,
} from './core/walletfile.js';
import { qrSvg } from './core/qr.js';
import { estimateVsize } from './core/tx.js';
import { fetchUsdPrice, formatUsd, saneUsd } from './core/price.js';
import { decodePsbt, encodePsbt, psbtTxid } from './core/psbt.js';
import { openNotes, sealNotes, cleanNote, historyCsv, MAX_NOTE } from './core/notes.js';

export const VERSION = '1.3.0';

const app = document.getElementById('app');
const store = openStore();

const S = {
  file: null,        // parsed wallet file
  prefs: null,       // { settings, secret }
  live: null,        // unlocked live section { net, liveSeed, vaultPub, liveKey }
  engine: null,
  syncing: false, syncError: null, fees: null,
  pay: null,         // a bitcoin: payment link the app was opened with, waiting for unlock
  usd: null, usdAt: 0, // BTC price in US dollars (mainnet only), refreshed every 10 minutes
};

// ---------- payment links ----------
// Fidelock can be opened with a payment request in the address, after the "#" so it never
// reaches any server: https://…/#bitcoin:bc1q…?amount=0.001 (also how the installed app
// receives bitcoin: links). It opens Send with the details filled in, once the wallet is
// unlocked; nothing is sent without the usual review and confirmation.
function takePaymentLink() {
  let text = '';
  try { text = decodeURIComponent(location.hash.slice(1)); } catch { return false; }
  if (!/^bitcoin:/i.test(text) || !parseBip21(text)) return false;
  S.pay = text;
  history.replaceState(null, '', location.pathname + location.search);
  return true;
}
function openPendingPayment() {
  if (!S.pay || !S.engine) return;
  const text = S.pay;
  S.pay = null;
  openSend(text);
}
window.addEventListener('hashchange', () => {
  if (!takePaymentLink()) return;
  if (S.engine) openPendingPayment();
  else route();
});

const DEFAULT_SETTINGS = { theme: 'system', lockMinutes: 10, servers: null, showUsd: true };
// Amounts are always shown and entered in BTC.
const settings = () => ({ ...DEFAULT_SETTINGS, ...((S.prefs && S.prefs.settings) || {}), unit: 'btc' });

// ---------- formatting ----------
// All amounts are kept as whole sats internally and shown and entered as BTC.
function fmtSats(sats, _unit, sign = false) {
  const v = Math.abs(sats);
  const s = `${Math.floor(v / 1e8).toLocaleString('en-US')}.${String(v % 1e8).padStart(8, '0')} BTC`;
  return (sats < 0 ? '−' : sign && sats > 0 ? '+' : '') + s;
}
function parseAmount(text) {
  const s = String(text).trim().replace(/[,_\s]/g, '').replace(/btc$/i, '');
  if (!s) throw new Error('Enter an amount.');
  if (!/^\d*(\.\d{0,8})?$/.test(s) || s === '.') throw new Error('Enter the amount in BTC, up to 8 decimal places, for example 0.0005.');
  const [w = '0', f = ''] = s.split('.');
  const sats = Number(w || '0') * 1e8 + Number(f.padEnd(8, '0'));
  if (!Number.isSafeInteger(sats) || sats <= 0) throw new Error('Enter an amount above zero.');
  if (sats > 21e14) throw new Error('That is more bitcoin than exists.');
  return sats;
}
const btcText = (sats) => (sats / 1e8).toFixed(8);
// Dollar value of an amount, or '' when the price is unknown or dollars are turned off.
function fmtUsd(sats) { return S.usd && settings().showUsd ? formatUsd(sats, S.usd) : ''; }
// The price comes from your blockchain server first (mempool.space publishes it), then
// from Coinbase or Kraken. It is refreshed with your balance, at most every 2 minutes.
async function loadPrice(force = false) {
  if (!S.engine || getNetwork(S.file.network).name !== 'mainnet' || !settings().showUsd) return;
  if (!force && S.usd && Date.now() - S.usdAt < 2 * 60 * 1000) return;
  let usd = await S.engine.esplora.usdPrice().catch(() => null);
  let source = null;
  if (usd && saneUsd(usd)) {
    try { source = new URL(S.engine.esplora.servers[S.engine.esplora.active] || S.engine.esplora.servers[0]).hostname; } catch { source = 'your server'; }
  } else {
    const p = await fetchUsdPrice().catch(() => null);
    if (p) ({ usd, source } = p); else usd = null;
  }
  if (usd) Object.assign(S, { usd, usdAt: Date.now(), usdSource: source });
}

// The amount box used by Send and Move. Type an amount in BTC, or press Max to fill in
// everything the chosen account can send after the network fee; typing again leaves Max.
// The dollar value is shown underneath when the price is known.
function amountField(estimateMax) {
  let max = false;
  let seq = 0;
  const amt = h('input', { class: 'input', inputmode: 'decimal', autocomplete: 'off', spellcheck: 'false', placeholder: '0.001' });
  const info = h('div', { class: 'small muted amount-info' });
  const maxBtn = h('button', { type: 'button', class: 'btn secondary small', 'aria-pressed': 'false', onclick: () => setMax() }, 'Max');
  const showInfo = (msg) => {
    if (msg) { info.textContent = msg; return; }
    let sats = 0;
    try { sats = amt.value.trim() ? parseAmount(amt.value) : 0; } catch { info.textContent = 'Enter the amount in BTC, for example 0.0005.'; return; }
    const usd = sats ? fmtUsd(sats) : '';
    info.textContent = max ? `Everything available, after the network fee${usd ? ` · ≈ ${usd}` : ''}` : usd ? `≈ ${usd}` : fmtUsd(1e8) ? `1 BTC ≈ ${fmtUsd(1e8)}` : '';
  };
  const leaveMax = () => {
    max = false;
    maxBtn.classList.remove('on');
    maxBtn.setAttribute('aria-pressed', 'false');
  };
  async function setMax() {
    max = true;
    maxBtn.classList.add('on');
    maxBtn.setAttribute('aria-pressed', 'true');
    const mine = ++seq;
    showInfo('Working out the maximum…');
    try {
      const sats = await estimateMax();
      if (mine !== seq || !max) return;
      amt.value = btcText(sats);
      showInfo();
    } catch (e) {
      if (mine !== seq) return;
      leaveMax();
      amt.value = '';
      showInfo(e.message);
    }
  }
  amt.addEventListener('input', () => {
    if (max) { leaveMax(); seq++; }
    showInfo();
  });
  showInfo();
  return {
    el: h('label', { class: 'field' }, h('span', null, 'Amount (BTC)'), h('div', { class: 'input-row' }, amt, maxBtn), info),
    get: () => (max ? { amount: 0, sendMax: true } : { amount: parseAmount(amt.value), sendMax: false }),
    set: (sats) => { if (max) leaveMax(); amt.value = btcText(sats); showInfo(); },
    refresh: () => (max ? setMax() : showInfo()),
  };
}

function when(ts) {
  const d = new Date(ts * 1000);
  const diff = (Date.now() - d.getTime()) / 1000;
  if (diff < 60) return 'Just now';
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

// ---------- preferences ----------
async function loadPrefs() {
  let p = null;
  try { const raw = await store.get('prefs'); p = raw ? JSON.parse(raw) : null; } catch { p = null; }
  S.prefs = p && typeof p === 'object' ? p : { settings: {}, secret: null };
  applyTheme();
}
async function savePrefs() { await store.put('prefs', JSON.stringify(S.prefs)); }
async function saveSetting(k, v) { S.prefs.settings = { ...S.prefs.settings, [k]: v }; await savePrefs(); }
function applyTheme() {
  const t = settings().theme;
  if (t === 'light' || t === 'dark') document.documentElement.setAttribute('data-theme', t);
  else document.documentElement.removeAttribute('data-theme');
}

// ---------- auto-lock ----------
let lockTimer = null;
function armLock() {
  clearTimeout(lockTimer);
  if (!S.live) return;
  lockTimer = setTimeout(() => { lock(); toast('Locked after inactivity'); }, settings().lockMinutes * 60000);
}
['pointerdown', 'keydown', 'touchstart'].forEach((ev) => document.addEventListener(ev, armLock, { passive: true }));

function lock() {
  closeSheet();
  if (S.engine) S.engine.lock();
  if (S.live) { wipe(S.live.liveSeed); wipe(S.live.liveKey); }
  Object.assign(S, { live: null, engine: null, fees: null, syncError: null, syncing: false, notes: null });
  clearTimeout(lockTimer);
  route();
}

// ---------- routing ----------
async function route() {
  if (!S.file) {
    const raw = await store.get('wallet');
    if (raw) {
      try { S.file = parseWalletFile(raw); } catch (e) { return renderBroken(e); }
    }
  }
  if (!S.file) return renderWelcome();
  if (!S.live) return renderUnlock();
  return renderHome();
}

function screen(...nodes) { app.replaceChildren(...nodes.flat().filter(Boolean)); window.scrollTo(0, 0); }
function logo(size = 30) { return h('img', { src: 'icon.svg', alt: '', width: size, height: size }); }

// ---------- welcome ----------
function renderWelcome() {
  screen(
    h('div', { class: 'hero' }, logo(84), h('h1', null, 'Fidelock'), h('p', null, 'Your Bitcoin, in your hands. Spend easily, store safely.')),
    h('div', { class: 'features' },
      feature('wallet', 'Live wallet', 'Everyday bitcoin, ready to send or receive at any moment.'),
      feature('shield', 'Cold vault', 'Long-term savings that only move with your password and a key file you keep elsewhere.'),
      feature('lock', 'Yours alone', 'No accounts, no cloud, no tracking. Your wallet file never leaves your devices.'),
    ),
    h('div', { class: 'stack' },
      h('button', { class: 'btn', onclick: () => renderCreate() }, 'Create a new wallet'),
      h('button', { class: 'btn secondary', onclick: () => renderImport() }, icon('upload'), 'Open a wallet file'),
    ),
    footer(),
  );
}
function feature(ic, title, text) {
  return h('div', { class: 'card feature' }, icon(ic), h('div', null, h('b', null, title), h('span', null, text)));
}
function footer() {
  return h('div', { class: 'footer' }, `Fidelock ${VERSION} · `,
    store.kind === 'desktop' ? 'Desktop app · saved in your Fidelock folder' : 'Web app · saved only in this browser');
}

function renderBroken(err) {
  screen(h('div', { class: 'hero' }, logo(64), h('h1', null, 'Wallet file problem')),
    note('bad', h('p', null, err.message), h('p', { class: 'small' }, 'Open one of your backup copies to continue.')),
    h('div', { class: 'spacer' }),
    h('button', { class: 'btn', onclick: () => renderImport(true) }, 'Open a backup copy'));
}

// ---------- create ----------
function strength(pw) {
  let classes = 0;
  if (/[a-z]/.test(pw)) classes++;
  if (/[A-Z]/.test(pw)) classes++;
  if (/[0-9]/.test(pw)) classes++;
  if (/[^A-Za-z0-9]/.test(pw)) classes++;
  const words = pw.trim().split(/\s+/).length;
  let bits = pw.length * Math.log2([1, 26, 52, 62, 94][classes] || 26);
  if (words >= 4) bits = Math.max(bits, words * 11);
  if (/^(.)\1+$/.test(pw) || /^(0123|1234|abcd|pass|qwer)/i.test(pw)) bits = Math.min(bits, 20);
  return bits;
}
function passwordField(label, onInput, autocomplete = 'new-password') {
  const input = h('input', { class: 'input', type: 'password', autocomplete, spellcheck: 'false' });
  const bar = h('div');
  const lbl = h('div', { class: 'meter-label' }, ' ');
  input.addEventListener('input', () => {
    const b = strength(input.value);
    const pct = Math.min(100, (b / 90) * 100);
    const [txt, col] = input.value.length < MIN_PASSWORD ? [`At least ${MIN_PASSWORD} characters`, 'var(--bad)'] : b < 50 ? ['Weak', 'var(--bad)'] : b < 70 ? ['Good', 'var(--warn)'] : ['Strong', 'var(--good)'];
    bar.style.width = (input.value ? pct : 0) + '%';
    bar.style.background = col;
    lbl.textContent = input.value ? txt : ' ';
    onInput && onInput();
  });
  return { el: h('label', { class: 'field' }, h('span', null, label), input, h('div', { class: 'meter' }, bar), lbl), input };
}
function plainPassword(label, autocomplete = 'new-password') {
  const input = h('input', { class: 'input', type: 'password', autocomplete, spellcheck: 'false' });
  return { el: h('label', { class: 'field' }, h('span', null, label), input), input };
}
function steps(n, total) { return h('div', { class: 'steps' }, [...Array(total)].map((_, i) => h('div', { class: i < n ? 'on' : '' }))); }
function backBtn(fn) { return h('button', { class: 'btn link', onclick: fn }, '← Back'); }

function renderCreate() {
  const draft = { password: '', keyfile: null, keyfileName: null };
  stepPassword(draft);
}

function stepPassword(d) {
  const err = h('div');
  const p1 = passwordField('Wallet password');
  const p2 = plainPassword('Repeat wallet password');
  const next = h('button', { class: 'btn', onclick: () => {
    err.replaceChildren();
    if (p1.input.value.length < MIN_PASSWORD) return err.append(note('bad', `Use at least ${MIN_PASSWORD} characters.`));
    if (p1.input.value !== p2.input.value) return err.append(note('bad', 'The passwords do not match.'));
    if (strength(p1.input.value) < 50) return err.append(note('bad', 'This password is too easy to guess. Add more words or characters.'));
    d.password = p1.input.value;
    stepVault(d);
  } }, 'Continue');
  screen(backBtn(renderWelcome), steps(1, 3),
    h('div', { class: 'stack' },
      h('h1', null, 'Choose a wallet password'),
      h('p', { class: 'muted' }, 'This one password opens Fidelock and your live wallet, and together with your key file it opens the cold vault. A long phrase of four or more random words works well.'),
      p1.el, p2.el,
      note('warn', h('b', null, 'There is no recovery phrase and no reset. '), 'If you forget this password, nobody can open the wallet, including us.'),
      err, next));
  p1.input.focus();
}

function stepVault(d) {
  const err = h('div');
  const kfStatus = h('div');
  const showKf = () => {
    kfStatus.replaceChildren(d.keyfile
      ? note('', h('b', null, 'Key file ready: '), d.keyfileName)
      : h('p', { class: 'small muted' }, 'Pick one option.'));
  };
  const newKf = h('button', { class: 'btn secondary', type: 'button', onclick: () => {
    const kf = makeKeyfile();
    d.keyfile = kf.material; d.keyfileName = 'fidelock-vault.fidekey';
    downloadFile('fidelock-vault.fidekey', kf.text, 'text/plain');
    showKf();
    toast('Key file saved to your downloads');
  } }, icon('key'), 'Create a key file');
  const fileIn = h('input', { type: 'file', class: 'hidden', onchange: async () => {
    const f = fileIn.files[0];
    if (!f) return;
    try { d.keyfile = newKeyfileMaterial(await readFileBytes(f), f.name); d.keyfileName = f.name; showKf(); } catch (e) { d.keyfile = null; showKf(); err.replaceChildren(note('bad', e.message)); }
    fileIn.value = '';
  } });
  const useKf = h('button', { class: 'btn secondary', type: 'button', onclick: () => fileIn.click() }, icon('file'), 'Use my own file');
  showKf();
  const next = h('button', { class: 'btn vault', onclick: async () => {
    err.replaceChildren();
    if (!d.keyfile) return err.append(note('bad', 'Create a key file or choose one.'));
    const done = busy(next, 'Creating your wallet…');
    try {
      const file = await createWallet({ network: 'mainnet', password: d.password, vaultPassword: d.password, keyfile: d.keyfile });
      await store.put('wallet', serializeWalletFile(file));
      await store.persist();
      S.file = file;
      S.live = await unlockLive(file, d.password);
      d.password = '';
      wipe(d.keyfile);
      stepBackup();
    } catch (e) { done(); err.append(note('bad', e.message)); }
  } }, icon('shield'), 'Create wallet');
  screen(backBtn(() => stepPassword(d)), steps(2, 3),
    h('div', { class: 'stack' },
      h('h1', null, 'Lock your cold vault'),
      h('p', { class: 'muted' }, 'Coins in the vault can only leave it with two things together: your wallet password and a key file. Keep the key file somewhere else, like a USB stick.'),
      h('div', { class: 'field' }, h('span', null, 'Key file'), h('div', { class: 'btn-row' }, newKf, useKf), fileIn),
      kfStatus,
      h('p', { class: 'small muted' }, 'Your own file must be secret and must never change, such as an SSH private key (not a .pub file). If the file ever changes, the vault cannot be opened.'),
      note('info', 'Keep the key file off this computer, for example on two USB sticks. Then someone who learns your password still cannot touch your savings.'),
      note('', h('b', null, 'What the vault is. '), 'A second, separately locked account in your wallet file, on this computer. It protects your savings if someone gets your wallet file or your password. It is not offline storage: if this computer is ever taken over by malware, the vault is at risk while you move coins out of it, so do that rarely.'),
      err, next));
}

function stepBackup() {
  let downloaded = 0;
  const name = walletFileName();
  const texts = [
    'I saved the wallet file in at least two places (for example a USB stick and another computer).',
    'I saved the key file in at least two places, apart from the wallet file.',
    'I understand there is no recovery phrase. My files and my password are the only way back in.',
  ];
  const checks = texts.map(() => h('input', { type: 'checkbox', onchange: () => upd() }));
  const labels = checks.map((c, i) => h('label', { class: 'check' }, c, h('span', null, texts[i])));
  const count = h('span', { class: 'small muted' });
  const dl = h('button', { class: 'btn secondary', onclick: () => {
    downloadFile(name, serializeWalletFile(S.file), 'application/json');
    downloaded++;
    count.textContent = `Saved ${downloaded} ${downloaded === 1 ? 'copy' : 'copies'}. Move copies to different places.`;
    upd();
  } }, icon('download'), 'Download wallet file');
  const go = h('button', { class: 'btn', disabled: true, onclick: () => { startSession(); } }, 'Open my wallet');
  const upd = () => { go.disabled = !(downloaded > 0 && checks.every((c) => c.checked)); };
  screen(steps(3, 3),
    h('div', { class: 'stack' },
      h('h1', null, 'Back up your wallet'),
      h('p', { class: 'muted' }, `Your wallet file (${name}) holds both the live wallet and the vault, locked by your password (and the vault also by your key file). It never changes, so a copy you make today works forever.`),
      dl, count,
      note('warn', h('b', null, 'Copy both files to at least two safe places. '), 'If this device breaks and you have no copy, the coins are lost. Good places: two USB sticks kept in different rooms, an external drive, another computer you own.'),
      ...labels, go));
}
function walletFileName() {
  const net = S.file.network === 'mainnet' ? '' : '-' + S.file.network;
  return `fidelock-wallet${net}-${S.file.id.slice(0, 6)}.fidelock`;
}

// ---------- import ----------
function renderImport(replace = false) {
  const err = h('div');
  const pw = plainPassword('Wallet password', 'current-password');
  let parsed = null;
  const info = h('div');
  const fileIn = h('input', { type: 'file', accept: '.fidelock', class: 'hidden', onchange: async () => {
    err.replaceChildren(); info.replaceChildren();
    const f = fileIn.files[0];
    if (!f) return;
    if (!/\.fidelock$/i.test(f.name)) { parsed = null; err.append(note('bad', 'Choose a .fidelock wallet file.')); return; }
    try {
      parsed = parseWalletFile(new TextDecoder().decode(await readFileBytes(f)));
      info.append(note('', h('b', null, f.name), ` · ${getNetwork(parsed.network).label} · created ${new Date(parsed.created * 1000).toLocaleDateString()}`));
      pw.input.focus();
    } catch (e) { parsed = null; err.append(note('bad', e.message)); }
  } });
  const pick = h('button', { class: 'btn secondary', onclick: () => fileIn.click() }, icon('file'), 'Choose wallet file');
  const open = h('button', { class: 'btn', onclick: async () => {
    err.replaceChildren();
    if (!parsed) return err.append(note('bad', 'Choose your .fidelock wallet file first.'));
    const done = busy(open, 'Opening…');
    try {
      const live = await unlockLive(parsed, pw.input.value);
      await store.put('wallet', serializeWalletFile(parsed));
      if (replace) { S.prefs = { settings: S.prefs.settings, secret: null }; await savePrefs(); }
      await store.persist();
      S.file = parsed; S.live = live;
      startSession();
    } catch (e) { done(); err.append(note('bad', e instanceof WrongSecretError ? e.message : e.message)); }
  } }, 'Open wallet');
  pw.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') open.click(); });
  screen(backBtn(() => (S.file ? renderUnlock() : renderWelcome())),
    h('div', { class: 'stack' },
      h('h1', null, 'Open a wallet file'),
      h('p', { class: 'muted' }, 'Choose a .fidelock file you saved before. It stays on this device.'),
      fileIn, pick, info, pw.el, err, open));
}

// ---------- unlock ----------
function renderUnlock() {
  const err = h('div');
  const pw = plainPassword('Password', 'current-password');
  const go = h('button', { class: 'btn', onclick: async () => {
    err.replaceChildren();
    const done = busy(go, 'Unlocking…');
    try {
      S.live = await unlockLive(S.file, pw.input.value);
      pw.input.value = '';
      startSession();
    } catch (e) { done(); err.append(note('bad', e.message)); pw.input.select(); }
  } }, icon('lock'), 'Unlock');
  pw.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') go.click(); });
  const net = getNetwork(S.file.network);
  screen(
    h('div', { class: 'hero' }, logo(72), h('h1', null, 'Welcome back'),
      h('p', null, net.name === 'mainnet' ? 'Enter your wallet password.' : `${net.label} wallet. Enter your password.`)),
    S.pay ? note('', h('b', null, 'Payment request. '), 'Unlock your wallet to review it. Nothing is sent until you confirm.') : null,
    h('div', { class: 'card stack' }, pw.el, err, go),
    h('div', { class: 'center' }, h('button', { class: 'btn link', onclick: () => renderImport(true) }, 'Open a different wallet file')),
    footer());
  pw.input.focus();
}

// ---------- session ----------
function servers() {
  const custom = settings().servers;
  return custom && custom.length ? custom : getNetwork(S.file.network).servers;
}
function startSession() {
  S.engine = new Engine({ net: S.live.net, liveSeed: S.live.liveSeed, vaultPub: S.live.vaultPub, esplora: new Esplora(servers()) });
  S.notes = openNotes(S.prefs.notes && S.prefs.notes[S.file.id], S.live.liveSeed, S.file.id);
  armLock();
  renderHome();
  refresh();
  openPendingPayment();
}

// A refresh belongs to the engine it started with: if the wallet is locked (and maybe
// unlocked again) meanwhile, its results are dropped and it does not block the next one.
async function refresh(full = true) {
  const eng = S.engine;
  if (!eng || eng.refreshing) return;
  eng.refreshing = true;
  S.syncing = true;
  renderHome();
  let error = null, fees = null;
  const side = Promise.all([eng.esplora.feeRates().then((f) => { fees = f; }).catch(() => {}), loadPrice(full)]);
  // First scan after unlocking: a quick pass shows balances in about half the time, then
  // the full scan (every address up to the gap limit) finishes in the background.
  let quickDone = false;
  if (full && !eng.lastSync) {
    try { await eng.sync(false, true); quickDone = true; } catch { /* the full scan below reports errors */ }
    if (S.engine === eng && eng.lastSync) renderHome();
  }
  await Promise.all([eng.sync(full, false, quickDone).catch((e) => { error = e.message; }), side]);
  eng.refreshing = false;
  if (S.engine !== eng) return;
  S.syncing = false;
  S.syncError = error;
  if (fees) S.fees = fees;
  renderHome();
}
setInterval(() => { if (S.engine && document.visibilityState === 'visible' && !document.querySelector('.overlay')) refresh(false); }, 90000);
setInterval(() => { if (store.heartbeat) store.heartbeat(); }, 10000);
if (store.heartbeat) store.heartbeat();
document.addEventListener('visibilitychange', () => { if (store.heartbeat && document.visibilityState === 'visible') store.heartbeat(); });

// ---------- home ----------
function renderHome() {
  if (!S.engine) return;
  const e = S.engine;
  const net = getNetwork(S.file.network);
  const synced = e.lastSync > 0;
  const total = e.live.total + e.vault.total;
  const refreshBtn = h('button', { class: 'icon-btn' + (S.syncing ? ' spin' : ''), 'aria-label': 'Refresh', title: 'Refresh', onclick: () => refresh() }, icon('refresh'));
  const pending = e.live.pending + e.vault.pending;

  const acct = (cls, ic, name, hint, sats, pend, onclick) =>
    h('button', { class: `card acct ${cls}`, onclick }, h('div', { class: 'dot' }, icon(ic)),
      h('div', { class: 'meta' }, h('div', { class: 'name' }, name), h('div', { class: 'hint' }, hint)),
      h('div', { class: 'bal' }, synced ? fmtSats(sats) : '…',
        synced && fmtUsd(sats) ? h('small', null, '≈ ' + fmtUsd(sats)) : null,
        synced && pend ? h('small', null, `${fmtSats(pend, undefined, true)} pending`) : null));
  const totalUsd = synced ? fmtUsd(total) : '';

  screen(
    h('div', { class: 'top' },
      h('div', { class: 'brand' }, logo(), 'Fidelock', net.name !== 'mainnet' ? h('span', { class: 'badge' }, net.label) : null),
      refreshBtn,
      h('button', { class: 'icon-btn', 'aria-label': 'Settings', title: 'Settings', onclick: () => openSettings() }, icon('settings')),
      h('button', { class: 'icon-btn', 'aria-label': 'Lock', title: 'Lock', onclick: () => lock() }, icon('lock'))),
    h('div', { class: 'stack' },
      S.syncError ? note('bad', S.syncError) : null,
      h('div', { class: 'card total' },
        h('div', { class: 'label' }, 'Total balance'),
        h('div', { class: 'amount' }, synced ? fmtSats(total) : '…'),
        totalUsd ? h('div', { class: 'usd' }, '≈ ' + totalUsd) : null,
        h('div', { class: 'sub' }, !synced ? 'Checking the blockchain…' : pending ? `${fmtSats(pending, undefined, true)} waiting for confirmation` : S.syncing ? 'Checking for updates…' : 'All confirmed'),
        fmtUsd(1e8) ? h('div', { class: 'sub price' }, `1 BTC ≈ ${fmtUsd(1e8)}${S.usdSource ? ' · ' + S.usdSource : ''}`) : null),
      h('div', { class: 'actions' },
        h('button', { class: 'action', onclick: () => openReceive('live') }, icon('receive'), 'Receive'),
        h('button', { class: 'action', onclick: () => openSend() }, icon('send'), 'Send'),
        h('button', { class: 'action', onclick: () => openMove() }, icon('move'), 'Move')),
      h('div', { class: 'accounts' },
        acct('live', 'wallet', 'Live wallet', 'Ready to spend', e.live.total, e.live.pending, () => openReceive('live')),
        acct('vault', 'shield', 'Cold vault', 'Needs your password + key file', e.vault.total, e.vault.pending, () => openReceive('vault')))),
    synced && backupCheckDue() ? note('', h('b', null, 'Check your backups. '),
      checkedAt('wallet') ? 'It has been a while since you checked that your backup copies still open.' : 'Make sure your copies of the wallet file and key file open. It takes a minute.',
      h('div', { style: 'margin-top:8px' }, h('button', { class: 'btn secondary small', onclick: () => openBackupCheck() }, icon('check'), 'Check now'))) : null,
    h('div', { class: 'section-title' }, 'Activity'),
    activity(),
    footer());
}

function activity() {
  const e = S.engine;
  const net = getNetwork(S.file.network);
  const items = e.history.slice();
  items.sort((a, b) => (b.time || 0) - (a.time || 0));
  if (!items.length) {
    return h('div', { class: 'card list' }, h('div', { class: 'empty' }, e.lastSync ? 'No activity yet. Tap Receive to get your first address.' : 'Loading…'));
  }
  const rows = items.slice(0, 50).map((t) => {
    const { title, amt, ic } = describeTx(t);
    const canChange = !t.confirmed && S.engine.replaceable(t).ok;
    const status = t.confirmed ? when(t.time) : canChange ? 'Pending · tap to speed up' : 'Pending';
    const memo = S.notes && S.notes[t.txid];
    const body = [h('div', { class: 'ico' }, icon(t.confirmed ? ic : 'clock')),
      h('div', { class: 'main' }, h('div', { class: 'title' }, title), h('div', { class: 'when' }, memo ? `${status} · ${memo}` : status)),
      h('div', { class: 'amt' + (amt > 0 && !t.kind.startsWith('to-') ? ' pos' : '') }, t.kind && t.kind.startsWith('to-') ? fmtSats(Math.abs(amt)) : fmtSats(amt, undefined, true))];
    return h('a', { class: 'row tx', href: '#', onclick: (ev) => { ev.preventDefault(); openPayment(t); } }, body);
  });
  return h('div', { class: 'card list' }, rows,
    items.length > 50 ? h('div', { class: 'empty small' }, `Showing the latest 50 of ${items.length}. Settings → History exports them all.`) : null);
}

// Saves (or, when empty, removes) the private note for a payment.
async function setNote(txid, text) {
  if (!S.notes || !S.live) return;
  const note = cleanNote(text);
  if (note) S.notes[txid] = note; else delete S.notes[txid];
  S.prefs.notes = { ...(S.prefs.notes || {}), [S.file.id]: sealNotes(S.notes, S.live.liveSeed, S.file.id) };
  await savePrefs();
}
function noteInput(value = '') {
  return h('input', { class: 'input', maxlength: MAX_NOTE, value, placeholder: 'For example: rent, or bought from Sam', autocomplete: 'off' });
}

function describeTx(t) {
  if (t.kind === 'to-vault') return { title: 'Moved to cold vault', amt: t.vault, ic: 'shield' };
  if (t.kind === 'to-live') return { title: 'Moved to live wallet', amt: t.live, ic: 'wallet' };
  if (t.kind === 'self') return { title: t.vault < 0 ? 'Payment cancelled · Cold vault' : 'Payment cancelled', amt: t.live + t.vault, ic: 'x' };
  if (t.kind === 'received') return { title: t.vault > 0 && t.live <= 0 ? 'Received · Cold vault' : 'Received · Live wallet', amt: t.live + t.vault, ic: 'receive' };
  return { title: t.vault < 0 ? 'Sent · Cold vault' : 'Sent', amt: t.live + t.vault, ic: 'send' };
}
const withUsd = (sats) => fmtSats(sats) + (fmtUsd(sats) ? ` · ≈ ${fmtUsd(sats)}` : '');

// ---------- pending payment: speed up or cancel ----------
function openPayment(t, sh = sheet(t.confirmed ? 'Payment' : 'Pending payment')) {
  const net = getNetwork(S.file.network);
  const r = t.confirmed ? { ok: false } : S.engine.replaceable(t);
  const { title, amt } = describeTx(t);
  if (t.kind === 'self' && !t.confirmed) sh.body.closest('.sheet').querySelector('h2').textContent = 'Pending cancel';
  const memo = noteInput((S.notes && S.notes[t.txid]) || '');
  const saved = h('span', { class: 'small muted' });
  const saveNote = h('button', { class: 'btn secondary small', onclick: async () => {
    await setNote(t.txid, memo.value);
    memo.value = (S.notes && S.notes[t.txid]) || '';
    saved.textContent = memo.value ? 'Saved' : 'Removed';
    renderHome();
  } }, 'Save note');
  const vsize = t.raw && t.raw.weight ? Math.ceil(t.raw.weight / 4) : 0;
  const outgoing = t.kind !== 'received';
  sh.set(
    h('div', { class: 'card' },
      kv('Type', title),
      t.kind === 'self'
        ? kv('Coming back to you', withUsd(t.raw ? t.raw.vout.reduce((s, o) => s + o.value, 0) : 0))
        : kv('Amount', withUsd(Math.abs(t.kind === 'sent' ? t.external || -amt : amt))),
      outgoing ? kv('Network fee paid', withUsd(t.fee) + (vsize ? ` (${Math.round((t.fee / vsize) * 10) / 10} sat/vB)` : '')) : null,
      kv('Status', t.confirmed ? `Confirmed · ${new Date(t.time * 1000).toLocaleString()}` : 'Waiting for confirmation'),
      h('div', { class: 'kv', style: 'display:block' }, h('span', { class: 'k' }, 'Transaction ID'),
        h('div', { class: 'mono small', style: 'word-break:break-all;margin-top:4px' }, t.txid))),
    h('label', { class: 'field' }, h('span', null, 'Note (private: only on this device, encrypted)'), memo),
    h('div', { class: 'input-row' }, saveNote, saved),
    t.confirmed ? null : r.ok
      ? note('', t.kind === 'sent'
        ? 'Taking too long? Pay a higher fee to speed it up, or cancel it to get the coins back. Either works only until the payment confirms.'
        : t.kind === 'self'
          ? 'This sends your coins back to you in place of the cancelled payment. If it is taking too long, pay a higher fee to speed it up.'
          : 'Taking too long? Pay a higher fee to speed it up. This works only until it confirms.')
      : note('', r.why),
    r.ok ? h('button', { class: 'btn', onclick: () => openReplace(sh, t, false) }, icon('zap'), 'Speed up') : null,
    h('button', { class: 'btn secondary', onclick: () => copyText(t.txid) }, icon('copy'), 'Copy transaction ID'),
    r.ok && t.kind === 'sent' ? h('button', { class: 'btn secondary', onclick: () => openReplace(sh, t, true) }, icon('x'), 'Cancel payment') : null,
    h('a', { class: 'btn secondary', href: `${net.explorer}/tx/${t.txid}`, target: '_blank', rel: 'noopener noreferrer' }, 'View on explorer'));
  loadPrice();
}

function openReplace(sh, t, cancel) {
  const fee = feePicker(null, cancel ? 'normal' : 'fast');
  const err = h('div');
  const next = h('button', { class: 'btn', onclick: async () => {
    err.replaceChildren();
    const done = busy(next, 'Preparing…');
    try {
      const plan = await S.engine.planReplacement({ txid: t.txid, feeRate: fee.rate(), cancel });
      reviewOnchain(sh, plan, () => openReplace(sh, t, cancel));
    } catch (e) { done(); err.append(note('bad', e.message)); }
  } }, 'Review');
  sh.set(backBtn(() => openPayment(t, sh)),
    h('h3', null, cancel ? 'Cancel this payment' : 'Speed up this payment'),
    note('', cancel
      ? 'Cancelling sends the coins back to your wallet with a higher fee, so the network takes it instead of the payment. If the payment confirms first, it goes through and the cancel is dropped.'
      : 'The payment stays exactly the same; only the fee goes up. The network requires a replacement to pay more than the old fee, so even Slow costs a little more than before.'),
    fee.el, err, next);
}

// ---------- receive ----------
function qrBlock(text) {
  const img = h('img', { alt: 'QR code', src: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(qrSvg(text)) });
  return h('div', { class: 'qr' }, img);
}

function openReceive(which = 'live') {
  const sh = sheet('Receive');
  const opts = [
    { value: 'live', label: 'Live', icon: 'wallet' },
    { value: 'vault', label: 'Cold vault', icon: 'shield' },
  ];
  const content = h('div', { class: 'stack' });
  const show = (w) => {
    const a = S.engine.account(w);
    if (!S.engine.lastSync) return content.replaceChildren(h('div', { class: 'empty' }, 'Checking which addresses are new… try again in a moment.'));
    const addr = a.receiveAddress();
    content.replaceChildren(
      qrBlock('bitcoin:' + addr),
      h('div', { class: 'addr' }, addr),
      h('button', { class: 'btn secondary', onclick: () => copyText(addr) }, icon('copy'), 'Copy address'),
      w === 'vault'
        ? note('', 'Anyone can send to your cold vault. Taking coins out needs your password and your key file.')
        : note('', 'A new address appears after each payment, for your privacy. Old addresses keep working.'));
  };
  sh.set(seg(opts, which, show), content);
  show(which);
}

// ---------- fee picker ----------
// Fee choice in plain words: how long it takes and roughly what it costs. The cost is
// for a typical payment; the exact fee is shown on the review screen before sending.
const TYPICAL_VSIZE = estimateVsize(1, [new Uint8Array(22), new Uint8Array(22)]);
function feePicker(onChange, initial = 'normal') {
  let live = !!S.fees;
  let f = S.fees || { fast: 10, normal: 5, slow: 2 };
  let pick = initial;
  const cost = (rate) => {
    const sats = Math.ceil(rate * TYPICAL_VSIZE);
    const usd = fmtUsd(sats);
    return usd ? (usd.startsWith('<') ? 'under $0.01' : `about ${usd}`) : `about ${fmtSats(sats)}`;
  };
  const custom = h('input', { class: 'input', inputmode: 'decimal' });
  // A typed rate: 0.1 to 1000, at most one decimal place. Returns null when it is not one.
  const typedRate = () => {
    const t = custom.value.trim().replace(',', '.');
    if (!/^\d+(\.\d)?$/.test(t)) return null;
    const v = Number(t);
    return v >= 0.1 && v <= 1000 ? v : null;
  };
  const feedback = h('p', { class: 'small muted' });
  const wrap = h('div', { class: 'chips' });
  const render = () => wrap.replaceChildren(...[['fast', 'Fast', 'about 10 minutes'], ['normal', 'Normal', 'about 30 minutes'], ['slow', 'Slow', 'about 1 hour']].map(([k, label, eta]) =>
    h('button', { type: 'button', class: 'chip' + (k === pick ? ' on' : ''), onclick: () => { pick = k; custom.value = ''; showFeedback(); render(); onChange && onChange(); } },
      h('b', null, label), h('small', null, eta), h('small', null, cost(f[k])))));
  // Says what a typed rate means: its rough cost and wait, and whether it is too low or more than needed.
  const showFeedback = () => {
    const t = custom.value.trim();
    feedback.className = 'small muted';
    if (!t) { feedback.textContent = ''; return; }
    const v = typedRate();
    if (v === null) {
      feedback.className = 'small warn-text';
      feedback.textContent = 'Enter a number from 0.1 to 1000, with at most one decimal (for example 0.5). 0.1 is the lowest rate the network accepts.';
      return;
    }
    let eta;
    if (!live) eta = 'current wait times could not be loaded';
    else if (v >= f.fast) eta = 'about 10 minutes';
    else if (v >= f.normal) eta = 'about 30 minutes';
    else if (v >= f.slow) eta = 'about 1 hour';
    else eta = 'slower than Slow: it may take hours or days';
    feedback.textContent = `${cost(v)[0].toUpperCase()}${cost(v).slice(1)} for a typical payment, ${eta}.`;
    if (live && v > f.fast * 2 && v > f.fast + 2) {
      feedback.className = 'small warn-text';
      feedback.textContent += ` That is more than Fast needs (${f.fast}), so you would pay extra without it arriving sooner.`;
    }
  };
  custom.addEventListener('input', () => { pick = custom.value.trim() ? 'custom' : initial; showFeedback(); render(); onChange && onChange(); });
  render();
  const guide = h('p', { class: 'muted' });
  const showRates = () => {
    custom.placeholder = live ? `Right now: Fast ${f.fast} · Normal ${f.normal} · Slow ${f.slow}` : 'A number, 0.1 or more';
    guide.textContent = live
      ? `A good rate is one of the numbers in the box below: those are what the network needs right now (Fast ${f.fast}, Normal ${f.normal}, Slow ${f.slow}), the same as mempool.space's High, Medium and Low priority. 0.1 is the lowest the network accepts, and more than Fast does not arrive any sooner.`
      : 'Loading current rates… Until they arrive, Fast, Normal and Slow are rough guesses. 0.1 is the lowest rate the network accepts.';
  };
  showRates();
  // The Send screen can open before the rates have loaded: fetch them and update in place.
  if (!live && S.engine) S.engine.esplora.feeRates().then((rates) => {
    S.fees = f = rates; live = true;
    showRates(); showFeedback(); render(); onChange && onChange();
  }).catch(() => { guide.textContent = 'Current rates could not be loaded, so Fast, Normal and Slow are rough guesses. 0.1 is the lowest rate the network accepts. mempool.space shows today\'s rates.'; });
  const advanced = h('details', { class: 'small' }, h('summary', { class: 'muted' }, 'Advanced: set the fee rate yourself'),
    h('div', { class: 'stack', style: 'margin-top:8px' },
      h('p', { class: 'muted' }, 'Most people never need this: Fast, Normal and Slow already pick the right rate for you. The fee rate is how many satoshis (0.00000001 BTC) you pay per unit of the payment\'s size (sat/vB).'),
      guide,
      h('label', { class: 'field' }, h('span', null, 'Fee rate (sat/vB)'), custom),
      feedback));
  return {
    el: h('div', { class: 'field' }, h('span', null, 'Speed'), wrap,
      h('p', { class: 'small muted', style: 'margin-top:8px' }, 'A higher fee gets your payment confirmed sooner. You see the exact fee before you send.'),
      advanced),
    rate: () => {
      if (pick !== 'custom') return f[pick];
      const v = typedRate();
      if (v === null) throw new Error('Enter a fee rate from 0.1 to 1000, or pick Fast, Normal or Slow.');
      return v;
    },
  };
}

function vaultAuth(text = 'Enter your wallet password and choose your key file to approve this. (Wallets made before version 1.0.3 may have a separate vault password: use that one.)') {
  const pw = plainPassword('Wallet password', 'off');
  let material = null;
  const name = h('span', { class: 'small muted' }, 'No key file chosen');
  const fileIn = h('input', { type: 'file', class: 'hidden', onchange: async () => {
    const f = fileIn.files[0];
    if (!f) return;
    try { material = keyfileMaterial(await readFileBytes(f)); name.textContent = f.name; } catch (e) { material = null; name.textContent = e.message; }
    fileIn.value = '';
  } });
  const el = h('div', { class: 'stack' },
    note('', h('b', null, 'Cold vault. '), text),
    pw.el,
    h('div', { class: 'field' }, h('span', null, 'Key file'),
      h('div', { class: 'input-row' }, h('button', { type: 'button', class: 'btn secondary small', onclick: () => fileIn.click() }, icon('key'), 'Choose key file'), name), fileIn));
  return { el, get: () => ({ password: pw.input.value, keyfile: material }), clear: () => { pw.input.value = ''; if (material) wipe(material); material = null; } };
}

// ---------- on-chain review + sign ----------
function reviewOnchain(sh, plan, back) {
  const net = getNetwork(S.file.network);
  const auth = plan.from === 'vault' ? vaultAuth() : null;
  const err = h('div');
  const pct = plan.fee / plan.amount;
  const own = (a) => (a === 'live' ? 'Your live wallet' : a === 'vault' ? 'Your cold vault' : null);
  const dest = own(plan.to) || plan.recipient.address;
  const replacing = !!plan.replaces;
  // Some malware swaps a copied address for its own. The review shows the address in
  // groups with the start and end highlighted, and for larger amounts asks you to type
  // its last 4 characters, which a swapped address will not match.
  const external = !replacing && !own(plan.to);
  const memo = replacing ? null : noteInput();
  // The note to keep with the new transaction: what was typed, or, for a speed-up or
  // cancel, the note of the payment it replaces.
  const noteFor = () => (memo ? memo.value : (S.notes && S.notes[plan.replaces]) || '');
  const confirmIn = external && plan.amount >= CONFIRM_ADDRESS_FROM
    ? h('input', { class: 'input mono', maxlength: 4, autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false', placeholder: '····' }) : null;
  const send = h('button', { class: 'btn ' + (plan.from === 'vault' ? 'vault' : 'live'), onclick: async () => {
    err.replaceChildren();
    if (confirmIn && confirmIn.value.trim().toLowerCase() !== plan.recipient.address.slice(-4).toLowerCase()) {
      err.append(note('bad', confirmIn.value.trim()
        ? 'Those characters do not match the end of this address. Compare it with the address you were given: if they differ, your copied address may have been swapped. Do not send.'
        : 'Type the last 4 characters of the address you were given.'));
      return;
    }
    const done = busy(send, plan.from === 'vault' ? 'Opening vault and signing…' : 'Signing…');
    try {
      let signed;
      if (plan.from === 'vault') {
        const { password, keyfile } = auth.get();
        if (!keyfile) throw new Error('Choose your key file.');
        signed = await S.engine.signVault(plan, S.file, S.live, password, keyfile);
        auth.clear();
      } else signed = S.engine.signLive(plan);
      busy(send, 'Sending…');
      await S.engine.broadcast(signed);
      if (cleanNote(noteFor())) await setNote(signed.txid, plan.cancel ? `Cancelled: ${noteFor()}` : noteFor());
      sh.set(h('div', { class: 'stack center' },
        h('div', { class: 'acct live' }, h('div', { class: 'dot', style: 'margin:8px auto' }, icon('check'))),
        h('h2', null, plan.cancel ? 'Cancel sent' : replacing ? 'Sped up' : plan.to === 'vault' ? 'Moved to your cold vault' : plan.to === 'live' ? 'Moved to your live wallet' : 'Sent'),
        h('p', { class: 'muted' }, plan.cancel
          ? `${fmtSats(plan.amount)} is coming back to ${own(plan.to).toLowerCase()}. If the original payment confirms first, it goes through instead.`
          : replacing ? 'The payment now pays a higher fee and should confirm sooner.'
            : `${fmtSats(plan.amount)} is on its way. It confirms in the next blocks.`),
        h('a', { class: 'btn secondary', href: `${net.explorer}/tx/${signed.txid}`, target: '_blank', rel: 'noopener noreferrer' }, 'View on explorer'),
        h('button', { class: 'btn', onclick: () => sh.close() }, 'Done')));
      setTimeout(() => refresh(false), 2500);
    } catch (e) { done(); err.append(note('bad', e.message)); }
  } }, plan.from === 'vault' ? icon('shield') : icon(replacing ? 'zap' : 'send'),
  plan.cancel ? 'Cancel payment now' : replacing ? 'Speed up now' : plan.to === 'live' || plan.to === 'vault' ? 'Move now' : 'Send now');
  const offlineBtn = plan.from === 'vault'
    ? h('button', { class: 'btn secondary', onclick: () => exportForOffline(sh, plan, noteFor()) }, icon('file'), 'Sign on an offline computer instead') : null;
  if (replacing) {
    const orig = own(plan.original.to) || plan.original.to;
    sh.set(backBtn(back),
      h('div', { class: 'card' },
        plan.cancel ? kv('Cancelling', `${fmtSats(plan.original.amount)} to ${orig}`, !own(plan.original.to)) : kv('Payment to', orig, !own(plan.original.to)),
        plan.cancel ? kv('Back to', own(plan.to)) : kv('Amount', withUsd(plan.amount)),
        plan.cancel ? kv('You get back', withUsd(plan.amount)) : null,
        kv('Fee paid before', withUsd(plan.oldFee)),
        kv('New fee', withUsd(plan.fee)),
        plan.cancel ? null : kv('Extra cost', withUsd(plan.fee - plan.oldFee))),
      plan.fee / plan.vsize > 150 ? note('warn', 'This network fee is unusually high right now. Go back and choose a slower speed unless you need it to confirm fast.') : null,
      plan.cancel ? note('warn', 'If the original payment confirms before the cancel does, the payment goes through and the cancel is dropped.') : null,
      auth ? auth.el : null, err, send, offlineBtn);
    return;
  }
  sh.set(backBtn(back),
    h('div', { class: 'card' },
      external
        ? h('div', { class: 'kv', style: 'display:block' }, h('span', { class: 'k' }, 'To'), addrGroups(plan.recipient.address))
        : kv('To', dest),
      kv('From', plan.from === 'vault' ? 'Cold vault' : 'Live wallet'),
      kv('Amount', fmtSats(plan.amount) + (fmtUsd(plan.amount) ? ` · ≈ ${fmtUsd(plan.amount)}` : '')),
      kv('Network fee', fmtSats(plan.fee) + (fmtUsd(plan.fee) ? ` · ≈ ${fmtUsd(plan.fee)}` : '')),
      kv('Total', fmtSats(plan.amount + plan.fee) + (fmtUsd(plan.amount + plan.fee) ? ` · ≈ ${fmtUsd(plan.amount + plan.fee)}` : ''))),
    pct > 0.1 ? note('warn', `The fee is ${Math.round(pct * 100)}% of the amount. Consider sending a larger amount or a slower fee.`) : null,
    plan.fee / plan.vsize > 150 ? note('warn', 'This network fee is unusually high right now. Go back and choose Normal or Slow unless you need it to confirm fast.') : null,
    external ? note('warn', 'Compare the highlighted start and end with the address you were given. Some malware swaps copied addresses, and Bitcoin payments cannot be reversed.') : null,
    confirmIn ? h('label', { class: 'field' }, h('span', null, 'Type the last 4 characters of the address you were given'), confirmIn,
      h('p', { class: 'small muted', style: 'margin-top:6px' }, 'Asked for payments of 0.001 BTC or more. Read them from where you got the address, not from this screen.')) : null,
    h('label', { class: 'field' }, h('span', null, 'Note (optional, private)'), memo),
    auth ? auth.el : null, err, send, offlineBtn);
}
const CONFIRM_ADDRESS_FROM = 100000; // sats (0.001 BTC)
// An address in groups of 4, with the last 4 characters always a group of their own
// (they are what you are asked to type), and the first two and last two groups highlighted.
function groupAddress(addr) {
  return [...(addr.slice(0, -4).match(/.{1,4}/g) || []), addr.slice(-4)];
}
function addrGroups(addr) {
  const g = groupAddress(addr);
  return h('div', { class: 'addr-groups' }, g.map((x, i) => h('span', null, i < 2 || i >= g.length - 2 ? h('b', null, x) : x)));
}
function kv(k, v, mono = false) { return h('div', { class: 'kv' }, h('span', { class: 'k' }, k), h('span', { class: 'v' + (mono ? ' mono' : '') }, v)); }

// ---------- send ----------
function parseBip21(text) {
  const m = /^bitcoin:([^?]+)(\?(.*))?$/i.exec(text.trim());
  if (!m) return null;
  const params = new URLSearchParams(m[3] || '');
  let amount = null;
  const a = params.get('amount');
  if (a && /^\d+(\.\d{1,8})?$/.test(a)) amount = parseAmount(a, 'btc');
  return { address: m[1], amount };
}

function openSend(prefill = '') {
  const sh = sheet('Send');
  let from = 'live';
  const dest = h('textarea', { class: 'input', rows: 2, placeholder: 'Bitcoin address (bc1…, 1… or 3…)', spellcheck: 'false', autocapitalize: 'off' });
  dest.value = prefill;
  // The maximum depends on the account and the fee; the address type barely changes it, so an
  // address of your own stands in until one is entered (Review always uses the real one).
  const amount = amountField(async () => {
    const to = isValidAddress(dest.value.trim(), S.live.net) ? dest.value.trim() : from === 'live' ? 'vault' : 'live';
    return (await S.engine.plan({ from, to, amount: 0, sendMax: true, feeRate: fee.rate() })).amount;
  });
  const fee = feePicker(() => amount.refresh());
  const err = h('div');
  const fromSeg = seg([
    { value: 'live', label: 'Live', icon: 'wallet' },
    { value: 'vault', label: 'Cold vault', icon: 'shield' },
  ], from, (v) => { from = v; amount.refresh(); });
  const scanBtn = 'BarcodeDetector' in window ? h('button', { type: 'button', class: 'btn secondary small', onclick: () => scan() }, icon('scan'), 'Scan') : null;

  // Accepts a plain address or a bitcoin: payment link (with an optional amount).
  const inspect = () => {
    const bip = parseBip21(dest.value.trim());
    if (bip) {
      dest.value = bip.address;
      if (bip.amount) amount.set(bip.amount);
    }
  };
  dest.addEventListener('change', inspect);
  dest.addEventListener('paste', () => setTimeout(inspect, 0));

  const next = h('button', { class: 'btn', onclick: async () => {
    err.replaceChildren();
    inspect();
    const v = dest.value.trim();
    const done = busy(next, 'Preparing…');
    try {
      if (!isValidAddress(v, S.live.net)) throw new Error('This is not a valid Bitcoin address.');
      const plan = await S.engine.plan({ from, to: v, ...amount.get(), feeRate: fee.rate() });
      reviewOnchain(sh, plan, () => openSend(dest.value));
    } catch (e) { done(); err.append(note('bad', e.message)); }
  } }, 'Review');

  sh.set(prefill && /^bitcoin:/i.test(prefill) ? note('warn', 'Filled in from a payment link. Check the address and amount before you send.') : null,
    h('div', { class: 'field' }, h('span', null, 'From'), fromSeg),
    h('label', { class: 'field' }, h('span', { style: 'display:flex;justify-content:space-between;align-items:center' }, 'To', scanBtn), dest),
    amount.el, fee.el,
    h('p', { class: 'small muted' }, `Live ${fmtSats(S.engine.live.total)} · Vault ${fmtSats(S.engine.vault.total)}`),
    err, next);
  if (prefill) inspect();
  loadPrice().then(() => amount.refresh());
}

// ---------- move ----------
function openMove() {
  const sh = sheet('Move between live and cold');
  let dir = 'to-vault';
  const accounts = () => (dir === 'to-vault' ? { from: 'live', to: 'vault' } : { from: 'vault', to: 'live' });
  const amount = amountField(async () => (await S.engine.plan({ ...accounts(), amount: 0, sendMax: true, feeRate: fee.rate() })).amount);
  const fee = feePicker(() => amount.refresh());
  const err = h('div');
  const explain = h('div');
  const upd = () => explain.replaceChildren(dir === 'to-vault'
    ? note('', `Move savings into the cold vault. Available in live: ${fmtSats(S.engine.live.total)}. `,
      h('span', { class: 'small muted' }, 'The vault stays locked in your wallet file on this computer: it guards against a stolen file or password, not against malware on this computer.'))
    : note('warn', `Taking coins out of the vault needs your wallet password and key file. In the vault: ${fmtSats(S.engine.vault.total)}.`));
  const next = h('button', { class: 'btn', onclick: async () => {
    err.replaceChildren();
    const done = busy(next, 'Preparing…');
    try {
      const plan = await S.engine.plan({ ...accounts(), ...amount.get(), feeRate: fee.rate() });
      reviewOnchain(sh, plan, () => openMove());
    } catch (e) { done(); err.append(note('bad', e.message)); }
  } }, 'Review');
  sh.set(seg([{ value: 'to-vault', label: 'Live → Vault', icon: 'shield' }, { value: 'to-live', label: 'Vault → Live', icon: 'wallet' }], dir, (v) => { dir = v; upd(); amount.refresh(); }),
    explain, amount.el,
    fee.el, err, next);
  upd();
  loadPrice().then(() => amount.refresh());
}

// ---------- QR scanning ----------
async function scan() {
  let stream;
  const video = h('video', { class: 'scan', playsinline: true, muted: true });
  const sh = sheet('Scan QR code', () => { if (stream) stream.getTracks().forEach((t) => t.stop()); });
  sh.set(video, h('p', { class: 'small muted center' }, 'Point the camera at a QR code.'));
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    // Closed while the camera was starting: the close handler ran before the stream existed.
    if (!video.isConnected) { stream.getTracks().forEach((t) => t.stop()); return; }
    video.srcObject = stream;
    await video.play();
    const det = new window.BarcodeDetector({ formats: ['qr_code'] });
    const loop = async () => {
      if (!video.isConnected) return;
      try {
        const codes = await det.detect(video);
        if (codes.length) { const t = codes[0].rawValue; sh.close(); openSend(t); return; }
      } catch { /* keep trying */ }
      setTimeout(loop, 250);
    };
    loop();
  } catch (e) { sh.set(note('bad', 'Camera not available: ' + e.message)); }
}

// ---------- settings ----------
// ---------- offline signing ----------
// A cold vault payment can be signed on a computer that is never online: this computer
// saves an unsigned payment file (BIP174), the offline one checks and signs it, and this
// one checks the signatures and sends it. The key file never touches this computer.
const acctName = (a) => (a === 'vault' ? 'cold vault' : 'live wallet');

function exportForOffline(sh, plan, memo = '') {
  const psbt = S.engine.exportPsbt(plan);
  if (cleanNote(memo)) setNote(psbtTxid(psbt), plan.cancel ? `Cancelled: ${memo}` : memo);
  const name = `fidelock-unsigned-${psbtTxid(psbt).slice(0, 8)}.psbt`;
  downloadFile(name, encodePsbt(psbt), 'application/octet-stream');
  sh.set(
    h('div', { class: 'stack center' },
      h('div', { class: 'acct vault' }, h('div', { class: 'dot', style: 'margin:8px auto' }, icon('file'))),
      h('h2', null, 'Payment file saved')),
    note('', h('b', null, name), ' is not signed. On its own it cannot move any coins.'),
    h('ol', { class: 'howto' },
      h('li', null, 'Copy it to a USB stick.'),
      h('li', null, 'On your offline computer, open Fidelock with a copy of this wallet file and choose Settings → Offline signing → ', h('b', null, 'Sign a payment file'), '. Check where the coins go, then sign with your password and key file.'),
      h('li', null, 'Bring the signed file back and choose ', h('b', null, 'Send a signed payment file'), '.')),
    h('button', { class: 'btn', onclick: () => openSendSigned(sh) }, icon('upload'), 'Send a signed payment file'),
    h('button', { class: 'btn secondary', onclick: () => sh.close() }, 'Done for now'));
}

// What a payment file does, output by output, as checked against this wallet.
function paymentCard(info) {
  return h('div', { class: 'card' },
    kv('From', info.from === 'vault' ? 'Cold vault' : 'Live wallet'),
    info.outputs.map((o) => (o.mine
      ? kv(o.mine === info.from ? `Back to your ${acctName(o.mine)} (change)` : `To your ${acctName(o.mine)}`, withUsd(o.value))
      : h('div', { class: 'kv', style: 'display:block' }, h('span', { class: 'k' }, `To · ${withUsd(o.value)}`),
        o.address ? addrGroups(o.address) : h('div', null, 'A non-standard output')))),
    kv('Network fee', withUsd(info.fee) + ` (${Math.round((info.fee / info.vsize) * 10) / 10} sat/vB)`),
    kv(`Total leaving the ${acctName(info.from)}`, withUsd(info.amount + info.fee)));
}
function feeWarnings(info) {
  return [
    info.fee / info.vsize > 150 ? note('warn', 'This network fee is unusually high.') : null,
    info.amount && info.fee > info.amount * 0.1 ? note('warn', `The fee is ${Math.round((info.fee / info.amount) * 100)}% of the amount.`) : null,
  ];
}

function openSignOffline(sh = sheet('Sign a payment file')) {
  const err = h('div');
  const body = h('div', { class: 'stack' });
  const show = (p, info) => {
    const auth = info.from === 'vault' ? vaultAuth('Enter your wallet password and choose your key file to sign this payment.') : null;
    const ext = info.outputs.filter((o) => !o.mine && o.address);
    const confirmIn = ext.length && info.amount >= CONFIRM_ADDRESS_FROM
      ? h('input', { class: 'input mono', maxlength: 4, autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false', placeholder: '····' }) : null;
    const signErr = h('div');
    const signBtn = h('button', { class: 'btn vault', onclick: async () => {
      signErr.replaceChildren();
      if (confirmIn && confirmIn.value.trim().toLowerCase() !== ext[0].address.slice(-4).toLowerCase()) {
        signErr.append(note('bad', confirmIn.value.trim()
          ? 'Those characters do not match the end of this address. If the address you were given is different, the payment file was changed. Do not sign it.'
          : 'Type the last 4 characters of the address you were given.'));
        return;
      }
      const done = busy(signBtn, 'Signing…');
      try {
        let password = '', keyfile = null;
        if (auth) { ({ password, keyfile } = auth.get()); if (!keyfile) throw new Error('Choose your key file.'); }
        const { psbt, txid } = await S.engine.signPsbt(p, S.file, S.live, password, keyfile);
        if (auth) auth.clear();
        const name = `fidelock-signed-${txid.slice(0, 8)}.psbt`;
        const bytes = encodePsbt(psbt);
        downloadFile(name, bytes, 'application/octet-stream');
        body.replaceChildren(
          note('good', h('b', null, name), ' is signed and saved. Copy it to your online computer and choose Settings → Offline signing → Send a signed payment file.'),
          h('button', { class: 'btn secondary', onclick: () => downloadFile(name, bytes, 'application/octet-stream') }, icon('download'), 'Save it again'));
      } catch (e) { done(); signErr.append(note('bad', e.message)); }
    } }, icon('key'), 'Sign payment');
    body.replaceChildren(...[paymentCard(info), ...feeWarnings(info),
      ext.length ? note('warn', 'Compare each address with the one you were given. A changed payment file would show a different address here.') : null,
      confirmIn ? h('label', { class: 'field' }, h('span', null, 'Type the last 4 characters of the address you were given'), confirmIn) : null,
      auth ? auth.el : null, signErr, signBtn].filter(Boolean));
  };
  const fileIn = h('input', { type: 'file', accept: '.psbt', class: 'hidden', onchange: async () => {
    const f = fileIn.files[0];
    fileIn.value = '';
    if (!f) return;
    err.replaceChildren(); body.replaceChildren();
    try {
      const p = decodePsbt(await readFileBytes(f));
      const info = S.engine.inspectPsbt(p);
      if (info.signed) throw new Error('This payment file is already signed. Take it to your online computer and choose Send a signed payment file.');
      show(p, info);
    } catch (e) { err.append(note('bad', e.message)); }
  } });
  sh.set(
    h('p', { class: 'muted' }, 'Use this on your offline computer. Choose the payment file made on your online computer: you check it here and sign it, so your key file never touches a computer that is online.'),
    navigator.onLine ? note('warn', 'This computer seems to be connected to a network. For full protection, sign on a computer that is never connected.') : null,
    h('button', { class: 'btn secondary', onclick: () => fileIn.click() }, icon('file'), 'Choose payment file'), fileIn, err, body);
}

function openSendSigned(sh = sheet('Send a signed payment file')) {
  const net = getNetwork(S.file.network);
  const err = h('div');
  const body = h('div', { class: 'stack' });
  const fileIn = h('input', { type: 'file', accept: '.psbt', class: 'hidden', onchange: async () => {
    const f = fileIn.files[0];
    fileIn.value = '';
    if (!f) return;
    err.replaceChildren(); body.replaceChildren();
    try {
      const info = S.engine.checkSignedPsbt(decodePsbt(await readFileBytes(f)));
      const sendErr = h('div');
      const send = h('button', { class: 'btn vault', onclick: async () => {
        sendErr.replaceChildren();
        const done = busy(send, 'Sending…');
        try {
          await S.engine.broadcast({ hex: info.hex, txid: info.txid });
          sh.set(h('div', { class: 'stack center' },
            h('div', { class: 'acct live' }, h('div', { class: 'dot', style: 'margin:8px auto' }, icon('check'))),
            h('h2', null, 'Sent'),
            h('p', { class: 'muted' }, `${fmtSats(info.amount)} is on its way. It confirms in the next blocks.`),
            h('a', { class: 'btn secondary', href: `${net.explorer}/tx/${info.txid}`, target: '_blank', rel: 'noopener noreferrer' }, 'View on explorer'),
            h('button', { class: 'btn', onclick: () => sh.close() }, 'Done')));
          setTimeout(() => refresh(false), 2500);
        } catch (e) { done(); sendErr.append(note('bad', e.message)); }
      } }, icon('send'), 'Send now');
      body.replaceChildren(...[paymentCard(info), ...feeWarnings(info),
        note('good', `Signatures checked: this payment was signed by your ${acctName(info.from)}.`), sendErr, send].filter(Boolean));
    } catch (e) { err.append(note('bad', e.message)); }
  } });
  sh.set(
    h('p', { class: 'muted' }, 'Choose the signed payment file you brought back from your offline computer. Fidelock checks every signature before sending.'),
    h('button', { class: 'btn secondary', onclick: () => fileIn.click() }, icon('file'), 'Choose signed file'), fileIn, err, body);
  loadPrice();
}

// ---------- backup check ----------
// There is no recovery phrase, so copies of the wallet file and the key file are the only
// way back. A USB stick or disk can fail quietly; checking the copies now and then catches it.
const DAY = 86400000;
const BACKUP_CHECK_DAYS = 180;
function checkedAt(what) { return (S.prefs && S.prefs.checks && S.prefs.checks[what]) || 0; }
function checkedText(what) { const t = checkedAt(what); return t ? 'last checked ' + new Date(t).toLocaleDateString() : 'not checked yet'; }
function backupCheckDue() { return Date.now() - checkedAt('wallet') > BACKUP_CHECK_DAYS * DAY; }
async function markChecked(what) { S.prefs.checks = { ...(S.prefs.checks || {}), [what]: Date.now() }; await savePrefs(); }

function openBackupCheck() {
  const sh = sheet('Check your backups');
  const walletOut = h('div');
  const keyOut = h('div');
  const cap = (t) => t[0].toUpperCase() + t.slice(1) + '.';
  const walletWhen = h('p', { class: 'small muted' });
  const keyWhen = h('p', { class: 'small muted' });
  const showWhen = () => {
    walletWhen.textContent = 'Choose a copy, for example from a USB stick. ' + cap(checkedText('wallet'));
    keyWhen.textContent = cap(checkedText('keyfile'));
  };
  showWhen();
  const walletIn = h('input', { type: 'file', accept: '.fidelock', class: 'hidden', onchange: async () => {
    const f = walletIn.files[0];
    walletIn.value = '';
    if (!f) return;
    try {
      const other = parseWalletFile(new TextDecoder().decode(await readFileBytes(f)));
      if (JSON.stringify(other) === JSON.stringify(S.file)) {
        await markChecked('wallet');
        showWhen();
        walletOut.replaceChildren(note('good', h('b', null, f.name), ' is a good copy of this wallet. It opens with your password.'));
      } else if (other.id === S.file.id) {
        walletOut.replaceChildren(note('bad', h('b', null, f.name), ' belongs to this wallet but has been changed or damaged. Replace it with a fresh copy (Download wallet file).'));
      } else walletOut.replaceChildren(note('bad', h('b', null, f.name), ' is a different wallet, not a copy of this one.'));
    } catch (e) { walletOut.replaceChildren(note('bad', h('b', null, f.name), ': ', e.message, ' Replace this copy.')); }
    renderHome();
  } });
  const auth = vaultAuth('Enter your wallet password and choose a copy of your key file. Fidelock checks that together they open the cold vault. Nothing is moved.');
  const checkKey = h('button', { class: 'btn secondary', onclick: async () => {
    keyOut.replaceChildren();
    const done = busy(checkKey, 'Checking…');
    try {
      const { password, keyfile } = auth.get();
      if (!keyfile) throw new Error('Choose a copy of your key file.');
      const seed = await unlockVault(S.file, S.live, password, keyfile);
      wipe(seed);
      auth.clear();
      await markChecked('keyfile');
      showWhen();
      keyOut.replaceChildren(note('good', 'This key file opens your cold vault.'));
    } catch (e) { keyOut.replaceChildren(note('bad', e.message)); }
    done();
  } }, icon('key'), 'Check this key file');
  sh.set(
    h('p', { class: 'muted' }, 'Your wallet file and, for the cold vault, your key file are the only way back to your coins. Check each copy every few months: USB sticks and disks can fail without warning.'),
    h('div', { class: 'card stack' }, h('h3', null, 'Wallet file copies'),
      walletWhen,
      h('button', { class: 'btn secondary', onclick: () => walletIn.click() }, icon('file'), 'Check a wallet file copy'), walletIn, walletOut),
    h('div', { class: 'card stack' }, h('h3', null, 'Key file copies'),
      keyWhen,
      auth.el, checkKey, keyOut));
}

function openSettings() {
  const sh = sheet('Settings');
  const st = settings();
  const net = getNetwork(S.file.network);

  // Backup
  const backup = h('div', { class: 'card stack' }, h('h2', null, 'Backup'),
    h('p', { class: 'muted small' }, 'Keep copies of the wallet file and the key file in at least two places each. The wallet file never changes, so old copies stay valid.'),
    h('p', { class: 'small' }, `Wallet file copies: ${checkedText('wallet')}`, h('br'), `Key file copies: ${checkedText('keyfile')}`),
    h('button', { class: 'btn secondary', onclick: () => { downloadFile(walletFileName(), serializeWalletFile(S.file), 'application/json'); toast('Wallet file saved'); } }, icon('download'), 'Download wallet file'),
    h('button', { class: 'btn secondary', onclick: () => openBackupCheck() }, icon('check'), 'Check your backup copies'));

  // Display
  const display = h('div', { class: 'card stack' }, h('h2', null, 'Display'),
    h('div', { class: 'field' }, h('span', null, 'US dollar value'),
      seg([{ value: 'on', label: 'Show' }, { value: 'off', label: 'Hide' }], st.showUsd ? 'on' : 'off', async (v) => {
        await saveSetting('showUsd', v === 'on');
        if (v === 'on') await loadPrice(true);
        renderHome();
      }),
      h('p', { class: 'small muted', style: 'margin-top:8px' }, 'Shown next to your BTC amounts. The price comes from your blockchain server (mempool.space), or from Coinbase or Kraken if it does not offer one. Payments are always made in BTC.')),
    h('div', { class: 'field' }, h('span', null, 'Theme'), seg([{ value: 'system', label: 'System' }, { value: 'light', label: 'Light' }, { value: 'dark', label: 'Dark' }], st.theme, async (v) => { await saveSetting('theme', v); applyTheme(); })));

  // Security
  const lockSel = h('select', { class: 'input', onchange: async () => { await saveSetting('lockMinutes', Number(lockSel.value)); armLock(); } },
    [1, 5, 10, 30, 60].map((m) => h('option', { value: m, selected: m === st.lockMinutes }, `${m} minute${m > 1 ? 's' : ''}`)));
  const security = h('div', { class: 'card stack' }, h('h2', null, 'Security'), h('label', { class: 'field' }, h('span', null, 'Lock after inactivity'), lockSel));

  // Server
  const srv = h('textarea', { class: 'input', rows: 2, spellcheck: 'false' });
  srv.value = (st.servers || net.servers).join('\n');
  const server = h('div', { class: 'card stack' }, h('h2', null, 'Blockchain server'),
    h('p', { class: 'muted small' }, 'Fidelock reads balances from an Esplora server. For the most privacy, run your own (mempool or electrs) and enter its API address here. One per line; the others are fallbacks.'),
    srv,
    h('div', { class: 'btn-row' },
      h('button', { class: 'btn secondary small', onclick: async () => {
        const list = srv.value.split(/\s+/).map((s) => s.trim()).filter(Boolean);
        if (!list.length || !list.every((u) => /^https:\/\/[^\s]+$/.test(u) || /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/.*)?$/.test(u))) return toast('Use https:// addresses (http:// only for this computer).', true);
        await saveSetting('servers', list); S.engine.esplora = new Esplora(list); toast('Server saved'); refresh();
      } }, 'Save'),
      h('button', { class: 'btn secondary small', onclick: async () => { await saveSetting('servers', null); srv.value = net.servers.join('\n'); S.engine.esplora = new Esplora(net.servers); toast('Default servers restored'); refresh(); } }, 'Use defaults')));

  // About
  const about = h('div', { class: 'card' }, kv('Version', VERSION), kv('Network', net.label), kv('Wallet ID', S.file.id, true),
    kv('Created', new Date(S.file.created * 1000).toLocaleDateString()), kv('App', store.kind === 'desktop' ? 'Desktop app' : 'Web app'), kv('Stored', store.kind === 'desktop' ? 'Your Fidelock data folder' : 'This browser only'));

  // Remove
  const remove = h('div', { class: 'card stack' }, h('h2', null, 'Remove from this device'),
    h('p', { class: 'muted small' }, 'Deletes the wallet from this device only. Do this only if you have working backup copies of the wallet file and key file.'),
    h('button', { class: 'btn danger', onclick: () => confirmRemove() }, 'Remove wallet…'));

  const offline = h('div', { class: 'card stack' }, h('h2', null, 'Offline signing'),
    h('p', { class: 'muted small' }, 'Keep your key file off the internet: prepare a cold vault payment here, sign it on a computer that is never online, then send it from here.'),
    h('button', { class: 'btn secondary', onclick: () => openSignOffline() }, icon('key'), 'Sign a payment file'),
    h('button', { class: 'btn secondary', onclick: () => openSendSigned() }, icon('upload'), 'Send a signed payment file'));

  const history = h('div', { class: 'card stack' }, h('h2', null, 'History'),
    h('p', { class: 'muted small' }, 'Every payment with its date, amount, fee, transaction ID and your note, as a spreadsheet file (CSV). The file is not encrypted.'),
    h('button', { class: 'btn secondary', onclick: () => {
      if (!S.engine || !S.engine.lastSync) return toast('Wait until the blockchain check has finished.', true);
      downloadFile(`fidelock-history-${new Date().toISOString().slice(0, 10)}.csv`, historyCsv(S.engine.history, S.notes || {}), 'text/csv');
      toast(`Exported ${S.engine.history.length} payments`);
    } }, icon('download'), 'Export history (CSV)'));

  sh.set(backup, offline, history, display, security, server, about, remove);
}

function confirmRemove() {
  const sh = sheet('Remove wallet');
  const inp = h('input', { class: 'input', placeholder: 'REMOVE' });
  const err = h('div');
  sh.set(note('bad', h('b', null, 'Without a backup copy, removing the wallet loses the coins forever. '), 'There is no recovery phrase.'),
    h('button', { class: 'btn secondary', onclick: () => downloadFile(walletFileName(), serializeWalletFile(S.file), 'application/json') }, icon('download'), 'Download wallet file first'),
    h('label', { class: 'field' }, h('span', null, 'Type REMOVE to confirm'), inp), err,
    h('button', { class: 'btn danger', onclick: async () => {
      if (inp.value.trim() !== 'REMOVE') return err.replaceChildren(note('bad', 'Type REMOVE in capital letters.'));
      await store.remove('wallet');
      S.prefs = { settings: S.prefs.settings, secret: null };
      await savePrefs();
      lock();
      S.file = null;
      route();
    } }, 'Remove wallet from this device'));
}

// ---------- start ----------
if ('serviceWorker' in navigator && store.kind === 'browser' && location.protocol === 'https:') {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
window.addEventListener('beforeunload', () => { if (S.live) lock(); });
(async () => {
  takePaymentLink();
  try { await loadPrefs(); await route(); } catch (e) {
    app.replaceChildren(note('bad', 'Fidelock could not start: ' + e.message));
  }
})();

