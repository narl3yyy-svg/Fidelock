// Where the wallet file lives.
// - In a browser: IndexedDB on this device only. Nothing is uploaded anywhere.
// - In the desktop app: files in your data folder, through the local Fidelock app
//   (127.0.0.1 only, protected by a random token).

const DB = 'fidelock';
const STORE = 'kv';

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('This browser blocks local storage. Fidelock cannot save a wallet here.'));
  });
}
async function idbOp(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => { db.close(); resolve(req && req.result); };
    tx.onerror = () => { db.close(); reject(tx.error); };
    tx.onabort = () => { db.close(); reject(tx.error || new Error('storage aborted')); };
  });
}

class BrowserStore {
  constructor() { this.kind = 'browser'; }
  async get(key) { const v = await idbOp('readonly', (s) => s.get(key)); return v === undefined ? null : v; }
  async put(key, value) { await idbOp('readwrite', (s) => s.put(value, key)); }
  async remove(key) { await idbOp('readwrite', (s) => s.delete(key)); }
  async persist() {
    try { if (navigator.storage && navigator.storage.persist) return await navigator.storage.persist(); } catch { /* ignore */ }
    return false;
  }
}

class DesktopStore {
  constructor(token) { this.kind = 'desktop'; this.token = token; }
  async _call(method, key, body) {
    const res = await fetch('/api/' + key, { method, body, headers: { 'x-fidelock-token': this.token, 'content-type': 'text/plain' }, cache: 'no-store' });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error((await res.text()) || 'The desktop app could not save the file.');
    return res.text();
  }
  get(key) { return this._call('GET', key); }
  async put(key, value) { await this._call('PUT', key, value); }
  async remove(key) { await this._call('DELETE', key); }
  async persist() { return true; }
  heartbeat() { return fetch('/api/ping', { method: 'POST', headers: { 'x-fidelock-token': this.token } }).catch(() => {}); }
  async location() { return this._call('GET', 'location'); }
}

export function openStore() {
  const params = new URLSearchParams(location.search);
  let token = params.get('desktop');
  if (token) {
    try { sessionStorage.setItem('fidelock-desktop', token); } catch { /* ignore */ }
    history.replaceState(null, '', location.pathname);
  } else {
    try { token = sessionStorage.getItem('fidelock-desktop'); } catch { token = null; }
  }
  if (token && /^[0-9a-f]{32,64}$/.test(token) && (location.hostname === '127.0.0.1' || location.hostname === 'localhost')) {
    return new DesktopStore(token);
  }
  return new BrowserStore();
}

// Saves text as a file in the browser's Downloads (or a place the person chooses).
export function downloadFile(name, text, type = 'application/octet-stream') {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.rel = 'noopener';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export function readFileBytes(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(new Uint8Array(r.result));
    r.onerror = () => reject(r.error || new Error('Could not read the file.'));
    r.readAsArrayBuffer(file);
  });
}
