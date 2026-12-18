// Cooperative manual release selection; NOT a security boundary against a malicious service worker.
const VERSION='1.0.4', CACHE='password-note-v'+VERSION, SHELL='index.html?v=104';
const FILES={
  "index.html?v=104": "07b554f9d28c837c494aca36cc4ee840a1f353661421276c7c16f33c6000998c",
  "style.css?v=104": "1896dcefacb54e82cb09e7070e9689b82e2d3d298143ceb9cbf61a1421192674",
  "app.js?v=104": "c7708e9565d988b01f8b1fec59d7d98121c3e574c48f08aacee564c15d414de9",
  "manifest.webmanifest": "e01c83ea938fc82a71f79e6372d07af734ef557c7bb82305c9bf557b8b615d89",
  "icon-192.png": "9cefffd26393c134b22a6ca017e68fb7b425ed3c83973960137c3c4f6eb9065f",
  "icon-512.png": "926efa094842f3763068ca7bda172c5d4b64416cdc2bbf3a0def727a194a7aa4"
};
const scope=new URL(self.registration.scope), absolute=f=>new URL(f,scope).href;
const META='password-note-manual-state-v1', MARK=absolute('__pn_approved_v1__');
async function approved(){const c=await caches.open(META),r=await c.match(MARK);if(!r)return null;const a=await r.json();if(!/^\d+\.\d+\.\d+$/.test(a.version)||a.cache!=='password-note-v'+a.version||!/^index\.html\?v=\d+$/.test(a.shell))throw Error('state');return a;}
async function setApproved(){const c=await caches.open(META);await c.put(MARK,new Response(JSON.stringify({version:VERSION,cache:CACHE,shell:SHELL}),{headers:{'Content-Type':'application/json'}}));}
async function stage(){
 // Download and verify everything before publishing the approved cache pointer.
 const entries=await Promise.all(Object.entries(FILES).map(async ([f,digest])=>{
  const url=absolute(f),r=await fetch(url,{cache:'reload',redirect:'error',credentials:'same-origin'});
  if(!r.ok||r.url!==url)throw Error('download');
  const bytes=await r.clone().arrayBuffer(),hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),x=>x.toString(16).padStart(2,'0')).join('');
  if(hash!==digest)throw Error('release content mismatch');return [url,r];
 }));
 const c=await caches.open(CACHE);await Promise.all(entries.map(([url,r])=>c.put(url,r)));
}
self.addEventListener('install',e=>e.waitUntil((async()=>{
 // One-time migration from pre-1.0.0 (or a fresh install). Later workers may install
 // automatically but cannot replace the approved shell without a cooperative apply message.
 if(!(await approved())){await stage();await self.skipWaiting();}
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{
 if(!(await approved())){const c=await caches.open(CACHE);if(!(await c.match(absolute(SHELL))))throw Error('missing shell');await setApproved();}
 await self.clients.claim();
})()));
let applying=false;
self.addEventListener('message',e=>{
 const port=e.ports[0];if(!port||!e.source?.url)return;
 const u=new URL(e.source.url);if(u.origin!==scope.origin||!u.pathname.startsWith(scope.pathname))return;
 if(!['PN_STATUS','PN_APPLY'].includes(e.data?.type))return;
 e.waitUntil((async()=>{try{
  let a=await approved();
  if(e.data.type==='PN_APPLY'&&a?.version!==VERSION){
   if(applying)throw Error('busy');applying=true;
   try{await stage();await setApproved();await self.skipWaiting();a=await approved();}finally{applying=false;}
  }
  port.postMessage({ok:true,version:VERSION,approved:a?.version||null});
 }catch{port.postMessage({ok:false});}})());
});
const unavailable=()=>new Response('Password Note: cached application unavailable. Do not delete site data; restore the trusted release or use your backup.',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}});
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url);if(u.origin!==scope.origin||!u.pathname.startsWith(scope.pathname))return;
 e.respondWith((async()=>{try{
  if(e.request.method!=='GET')return unavailable();const a=await approved();if(!a)return unavailable();
  const c=await caches.open(a.cache);
  const home=e.request.mode==='navigate'&&(u.pathname===scope.pathname||u.pathname===new URL('index.html',scope).pathname);
  const r=await c.match(home?absolute(a.shell):e.request);
  return r||unavailable();
 }catch{return unavailable();}})());
});
