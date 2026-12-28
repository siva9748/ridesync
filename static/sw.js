/* RideSync (SSN / SNUC) — Offline-Resilient Service Worker (v4)
 * Caches the app shell so the Active Ride Room & Visual Gate Handshake
 * remain accessible even with weak signal at SSN Main Gate.
 */

const CACHE_NAME = 'ridesync-shell-v16';
const SHELL_ASSETS = [
  '/',
  '/manifest.webmanifest',
  '/static/css/app.css',
  '/static/js/api.js',
  '/static/js/demo.js',
  '/static/js/helpers.js',
  '/static/js/app.js',
  '/static/icons/icon.svg',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/auth/') || url.pathname.startsWith('/ws/') || url.pathname.startsWith('/r/')) return;

  if (url.pathname.startsWith('/api/')) {
    // Only cache public catalog in SW; never cache /api/rooms/active (contains co-rider phones)
    const cacheableApi = url.pathname === '/api/catalog';
    event.respondWith(
      fetch(request)
        .then((resp) => {
          if (cacheableApi && resp.ok) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
          }
          return resp;
        })
        .catch(() => {
          if (cacheableApi) {
            return caches.match(request).then(
              (cached) =>
                cached ||
                new Response(JSON.stringify({ error: 'Offline — showing cached data where available.' }), {
                  status: 503,
                  headers: { 'Content-Type': 'application/json' },
                })
            );
          }
          return new Response(JSON.stringify({ error: 'You are offline.' }), {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
          });
        })
    );
    return;
  }

  if (request.mode === 'navigate' || url.pathname === '/') {
    event.respondWith(
      fetch(request, { cache: 'no-store' })
        .then((resp) => {
          if (resp.ok) {
            const copy = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put('/', copy));
          }
          return resp;
        })
        .catch(() => caches.match('/'))
    );
    return;
  }

  // Network-first (bypassing HTTP cache) for static JS/CSS so normal browsers always stay fresh
  event.respondWith(
    fetch(request, { cache: 'no-store' })
      .then((resp) => {
        if (resp.ok) {
          const copy = resp.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, copy));
        }
        return resp;
      })
      .catch(() => caches.match(request, { ignoreSearch: true }))
  );
});
