const CACHE='password-note-v0.1.3';
const SHELL='./index.html?v=013';
const FILES=[SHELL,'./style.css?v=013','./app.js?v=013','./manifest.webmanifest','./icon-192.png','./icon-512.png'];
const scope=new URL(self.registration.scope);
const absolute=f=>new URL(f,scope).href;
self.addEventListener('install',e=>e.waitUntil((async()=>{
  const c=await caches.open(CACHE);
  await c.addAll(FILES.map(f=>new Request(absolute(f),{cache:'reload'})));
  await self.skipWaiting();
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{
  const keys=await caches.keys();
  await Promise.all(keys.filter(k=>k.startsWith('password-note-')&&k!==CACHE).map(k=>caches.delete(k)));
  await self.clients.claim();
})()));
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET')return;
  const u=new URL(e.request.url);
  if(u.origin!==scope.origin)return;
  const home=e.request.mode==='navigate'&&(u.pathname===scope.pathname||u.pathname===new URL('index.html',scope).pathname);
  const exact=FILES.some(f=>absolute(f)===u.href);
  if(!home&&!exact)return;
  e.respondWith((async()=>{
    const c=await caches.open(CACHE);
    return (await c.match(home?absolute(SHELL):e.request))||fetch(e.request);
  })());
});
