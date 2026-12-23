// Offline podrška za statičke fajlove aplikacije.
const CACHE_NAME = "dnevnik-sezone-static-v1";
const CACHE_PREFIX = "dnevnik-sezone-static-";
const ROOT = self.registration.scope;

const ASSETS = [
    "./",
    "./index.html",
    "./style.css",
    "./script.js",
    "./jahorina.jpg",
    "./manifest.json",
    "./icon-192.png",
    "./icon-512.png"
].map(path => new URL(path, ROOT).href);

const STATIC_URLS = new Set(ASSETS);
const INDEX_URL = new URL("./index.html", ROOT).href;

self.addEventListener("install", event => {
    event.waitUntil((async () => {
        const cache = await caches.open(CACHE_NAME);
        await cache.addAll(ASSETS.map(url => new Request(url, {
            cache: "reload"
        })));
        await self.skipWaiting();
    })());
});

self.addEventListener("activate", event => {
    event.waitUntil((async () => {
        const keys = await caches.keys();
        await Promise.all(keys.filter(key =>
            key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME
        ).map(key => caches.delete(key)));
        await self.clients.claim();
    })());
});

self.addEventListener("fetch", event => {
    if (event.request.method !== "GET") return;
    const url = new URL(event.request.url);
    // Čuvamo samo poznate javne fajlove ovog projekta.
    // Zarade, lozinke, sigurnosne kopije i ostali lični podaci
    // nisu dio ove predmemorije.
    if (!STATIC_URLS.has(url.href)) return;

    event.respondWith((async () => {
        const cache = await caches.open(CACHE_NAME);
        try {
            const response = await fetch(event.request, { cache: "no-cache" });
            if (response.ok && response.type === "basic") {
                // Ako predmemorija nije dostupna, online prikaz i dalje radi.
                try {
                    await cache.put(event.request, response.clone());
                } catch (error) {
                    console.warn("Offline kopija nije osvježena:", error);
                }
            }
            return response;
        } catch (error) {
            const saved = await cache.match(event.request);
            if (saved) return saved;
            if (event.request.mode === "navigate") {
                const index = await cache.match(INDEX_URL);
                if (index) return index;
            }
            return new Response("Otvori aplikaciju dok imaš internet da bi bila dostupna i offline.", {
                status: 503,
                headers: { "Content-Type": "text/plain; charset=utf-8" }
            });
        }
    })());
});
