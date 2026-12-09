const CACHE = 'dl-shell-v4';
const SCOPE = new URL('./', self.location).pathname;
const SHELL = [SCOPE, SCOPE + 's/index.html', SCOPE + 's/icon-192.png', SCOPE + 'manifest.webmanifest'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET') return;
  // never cache API, job polling or the file download itself
  if (url.pathname.startsWith(SCOPE + 'api/') || url.pathname.startsWith(SCOPE + 'f/')) return;
  if (req.mode === 'navigate') {
    e.respondWith(fetch(req).catch(() => caches.match(SCOPE)));
    return;
  }
  e.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
});
