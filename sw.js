// Всё сохраняется при первом открытии. Дальше: ответ из кэша, свежая версия подтягивается в фоне.
const C='english-books-5',F=['./', 'audio/budget-report.mp3', 'audio/history-of-accounting.mp3', 'audio/stakeholders-1.mp3', 'audio/stakeholders-2.mp3', 'audio/stakeholders-3.mp3', 'audio/stakeholders-4.mp3', 'audio/stakeholders-5.mp3', 'audio/stakeholders-6.mp3', 'fin.json', 'fonts/golos-cyrillic.woff2', 'fonts/golos-latin.woff2', 'fonts/literata-cyrillic-italic.woff2', 'fonts/literata-cyrillic.woff2', 'fonts/literata-latin-italic.woff2', 'fonts/literata-latin.woff2', 'g2.json', 'g3.json', 'icons/180.png', 'icons/192.png', 'icons/512.png', 'img/image1.png', 'img/image2.png', 'img/image3.png', 'img/image4.jpeg', 'img/image5.png', 'img/image6.jpg', 'img/image7.jpeg', 'manifest.webmanifest'];
self.addEventListener('install',e=>e.waitUntil(caches.open(C).then(c=>c.addAll(F.map(u=>new Request(u,{cache:'reload'})))).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x.startsWith('english-books-')&&x!=C).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
  if(e.request.method!='GET'||new URL(e.request.url).origin!=location.origin)return;
  const key=e.request.mode=='navigate'?'./':e.request;
  e.respondWith(caches.open(C).then(async c=>{
    const hit=await c.match(key),net=fetch(e.request,{cache:'no-cache'}).then(async r=>{if(r.ok)await c.put(key,r.clone());return r});
    if(!hit)return net;
    e.waitUntil(net.catch(()=>{}));return hit;
  }));
});
