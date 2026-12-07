// Greenlit service worker: opens instantly and works offline with the last version.
// The app page is network-first (so updates arrive immediately); icons are cache-first.
// API, sign-in and Garmin routes are never cached.
const CACHE = "greenlit-v6";
const SHELL = ["/", "/manifest.webmanifest", "/icon-192.png", "/icon-512.png", "/apple-touch-icon.png", "/logo.png"];
self.addEventListener("install", (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin || /^\/(api|auth|garmin)\//.test(u.pathname) || u.pathname === "/version.json") return;
  if (e.request.mode === "navigate" || u.pathname === "/" || u.pathname.endsWith(".html")) {
    e.respondWith(fetch(e.request.url, { cache: "no-store", credentials: "same-origin" }).then((r) => { const copy = r.clone(); caches.open(CACHE).then((c) => c.put("/", copy)); return r; })
      .catch(() => caches.match("/").then((r) => r || caches.match(e.request))));
    return;
  }
  e.respondWith(caches.match(e.request).then((r) => r || fetch(e.request).then((res) => { if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); } return res; })));
});
// Morning notification: "Your score is ready". Tapping it opens (or focuses) the app on Today.
self.addEventListener("push", (e) => {
  let m = {}; try { m = e.data ? e.data.json() : {}; } catch (_) {}
  e.waitUntil(self.registration.showNotification(m.title || "Greenlit", { body: m.body || "Your score is ready.", icon: "/icon-192.png", badge: "/icon-192.png", tag: m.tag || ("greenlit-" + Date.now()), renotify: true, data: { url: m.url || "/#today" } }));
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "/#today";
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((cs) => {
    for (const c of cs) if (new URL(c.url).origin === location.origin) { c.navigate(url).catch(() => {}); return c.focus(); }
    return self.clients.openWindow(url);
  }));
});
