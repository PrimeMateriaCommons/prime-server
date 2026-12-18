const CACHE = 'prime-server-ui-v1';
const ASSETS = ['/ui', '/ui/prime_server_ui.wasm', '/ui/keycustody.js', '/ui/mailclient.js', '/ui/console.js'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)));
});

self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  e.respondWith(caches.match(e.request).then((r) => r || fetch(e.request)));
});
