// Offline support: keeps a copy of the app so it opens without a connection and
// cannot be swapped out mid-session. Never caches blockchain traffic.
const CACHE = 'fidelock-1.3.0';
const SHELL = [
  './', 'index.html', 'css/app.css', 'icon.svg', 'icon-192.png', 'icon-512.png', 'manifest.webmanifest',
  'js/app.js', 'js/ui.js', 'js/storage.js',
  'js/core/bytes.js', 'js/core/hash.js', 'js/core/secp256k1.js', 'js/core/encoding.js', 'js/core/bip32.js',
  'js/core/networks.js', 'js/core/chacha.js', 'js/core/tx.js', 'js/core/walletfile.js', 'js/core/esplora.js',
  'js/core/engine.js', 'js/core/qr.js', 'js/core/price.js', 'js/core/psbt.js', 'js/core/notes.js',
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then((hit) => hit || fetch(e.request)));
});
