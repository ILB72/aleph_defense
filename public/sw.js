const CACHE_NAME = 'aleph-public-shell-v1';
const SHELL_URLS = [
  '/',
  '/manifest.webmanifest',
  '/offline.html',
  '/icons/aleph-192.svg',
  '/icons/aleph-512.svg',
  '/auth.bundle.js',
];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(SHELL_URLS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(
    keys.filter(key => key.startsWith('aleph-public-shell-') && key !== CACHE_NAME)
      .map(key => caches.delete(key)),
  )).then(() => self.clients.claim()));
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin
      || url.pathname.startsWith('/api/') || url.pathname === '/aleph.json'
      || url.pathname === '/data.json') return;

  if (request.mode === 'navigate') {
    event.respondWith(fetch(request).catch(async () =>
      (await caches.match('/offline.html')) ?? Response.error()));
    return;
  }

  if (SHELL_URLS.includes(url.pathname)) {
    event.respondWith(caches.match(request).then(cached => cached ?? fetch(request)));
  }
});
