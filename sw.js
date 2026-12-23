// Only an inert offline notice is cached. Never cache app data, OAuth or Drive requests.
const CACHE='mw-offline-notice-v100rc1';
const OFFLINE=new URL('./offline.html', self.registration.scope).href;
self.addEventListener('install', event=>{event.waitUntil(caches.open(CACHE).then(cache=>cache.add(OFFLINE)));});
self.addEventListener('activate', event=>{event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('mw-offline-notice-')&&k!==CACHE).map(k=>caches.delete(k)))));});
self.addEventListener('fetch', event=>{
 const r=event.request;
 if(r.method!=='GET'||r.mode!=='navigate'||new URL(r.url).origin!==self.location.origin||!r.url.startsWith(self.registration.scope))return;
 event.respondWith(fetch(r,{cache:'no-store'}).catch(async()=> (await caches.match(OFFLINE))||new Response('MedWorkspace offline. Sambungkan internet.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}})));
});
