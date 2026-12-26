/* Chỉ lưu vỏ ứng dụng. Danh bạ không nằm ở đây và không có trên mạng.
   Đổi số phiên bản này mỗi khi sửa index.html, app.css, app.js hoặc hình ảnh. */
const VERSION = '2.1-9f56dcec88';
const CACHE = 'danhba-' + VERSION;
const FILES = [
  "./index.html",
  "./app.css",
  "./app.js",
  "./manifest.webmanifest",
  "./icons/icon-180.png",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
  "./img/ban-do-mac-dinh.svg",
  "./img/trong-dong.svg",
  "./fonts/bvp-la-600.woff2",
  "./fonts/bvp-la-700.woff2",
  "./fonts/bvp-vi-600.woff2",
  "./fonts/bvp-vi-700.woff2"
];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE)
    .then(c => c.addAll(FILES.map(u => new Request(u, { cache: 'reload' }))))
    .then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(ks => Promise.all(ks.filter(k => k.startsWith('danhba-') && k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  // Ảnh bản đồ nằm ở máy chủ khác: để trình duyệt tải trực tiếp, không lưu.
  if (req.method !== 'GET' || url.origin !== location.origin) return;
  if (!url.href.startsWith(self.registration.scope)) return;

  if (req.mode === 'navigate') {
    e.respondWith(caches.open(CACHE).then(c => c.match('./index.html')).then(r => r || fetch(req)));
  } else {
    e.respondWith(caches.open(CACHE).then(c => c.match(req, { ignoreSearch: true })).then(r => r || fetch(req)));
  }
});
