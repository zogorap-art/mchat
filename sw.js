const CACHE_NAME = "mchat-cache-v21";
const ASSETS = ["./", "./index.html", "./manifest.json", "./icon-192.png", "./icon-512.png", "./icon-180.png", "./icon-32.png", "./icon-16.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS.map((u) => new Request(u, { cache: "reload" })))));
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
  );
  self.clients.claim();
});

// Avval keshdan (ilova internetsiz ham darrov ochiladi), yangisi orqada yuklab qo'yiladi.
// Shu saytning fayllari va Firebase kutubxonalari. Firestore, worker kabi so'rovlarga tegilmaydi.
const LIBS = "https://www.gstatic.com/firebasejs/";
const LIB_FILES = ["app", "auth", "firestore"].map((n) => LIBS + "10.12.2/firebase-" + n + "-compat.js");

self.addEventListener("install", (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) =>
    Promise.all(LIB_FILES.map((u) => fetch(u, { mode: "no-cors" }).then((r) => cache.put(u, r)).catch(() => {})))
  ));
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  let url;
  try { url = new URL(req.url); } catch (e) { return; }
  const lib = req.url.startsWith(LIBS);
  if (!lib && url.origin !== self.location.origin) return;
  event.respondWith(caches.open(CACHE_NAME).then(async (cache) => {
    const key = req.mode === "navigate" ? "./index.html" : req;
    const hit = await cache.match(key);
    if (hit && lib) return hit;
    const net = fetch(req, lib ? undefined : { cache: "no-cache" }).then((response) => {
      if (response && (response.ok || response.type === "opaque")) cache.put(key, response.clone()).catch(() => {});
      return response;
    });
    if (!hit) return net;
    event.waitUntil(net.catch(() => {}));
    return hit;
  }));
});


// ===== Push bildirishnomalar (telefon bloklangan yoki ilova yopiq bo'lganda) =====
self.addEventListener("push", (event) => {
  let d = {};
  try { d = event.data ? event.data.json() : {}; } catch (e) {}
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const visible = wins.some((w) => w.visibilityState === "visible");

    if (d.kind === "callend") {
      const old = await self.registration.getNotifications({ tag: "mchat-call" });
      old.forEach((n) => n.close());
      if (visible) return;
      return self.registration.showNotification(d.title || "M-CHAT", {
        body: "O'tkazib yuborilgan qo'ng'iroq",
        icon: "icon-192.png", badge: "icon-192.png", tag: "mchat-missed"
      });
    }

    // Ilova ochiq bo'lsa, o'zi ko'rsatadi
    if (visible) return;

    const isCall = d.kind === "call";
    return self.registration.showNotification(isCall ? "📞 " + (d.title || "M-CHAT") : (d.title || "M-CHAT"), {
      body: d.body || "",
      icon: "icon-192.png",
      badge: "icon-192.png",
      tag: isCall ? "mchat-call" : "mchat-msg-" + (d.from || ""),
      renotify: true,
      requireInteraction: isCall,
      silent: false,
      actions: isCall ? [{ action: "accept", title: "📞 Qabul qilish" }, { action: "decline", title: "Rad etish" }] : [],
      vibrate: isCall ? [500, 250, 500, 250, 500, 250, 500] : [200, 100, 200],
      data: { kind: d.kind, from: d.from }
    });
  })());
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  if (event.action === "decline") return;
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const w of wins) {
      if ("focus" in w) { await w.focus(); return; }
    }
    return self.clients.openWindow("./");
  })());
});
