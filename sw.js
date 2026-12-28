// Offline-Hülle der App + Hintergrund-Aktualisierung.
// Daten von api.github.com werden hier nie im Klartext gespeichert – nur die verschlüsselten Dateien.
const C='zuhause-v95';
const CORE=['./','index.html','kern.js','firma.js','steuer.js','app.js','manifest.webmanifest','vendor/argon2.umd.min.js','notfall.html','notfall.js','notfall.webmanifest','vendor/qrcode.min.js','vendor/jsqr.min.js','vendor/nacl-fast.min.js','watch.scriptable.js',
 'fonts/poppins-latin-400-normal.woff2','fonts/poppins-latin-600-normal.woff2','fonts/poppins-latin-700-normal.woff2','fonts/lilita-one-latin-400-normal.woff2',
 'icons/icon-192.png','icons/icon-512.png','icons/apple-touch-icon.png'];
// Belegerkennung (ca. 9 MB) – damit Bons auch ohne Internet gelesen werden können
const OCR=['vendor/fflate.min.js','vendor/pdf.min.mjs','vendor/pdf.worker.min.mjs','vendor/zxing-reader.js','vendor/zxing_reader.wasm','vendor/ocr/tesseract.min.js','vendor/ocr/worker.min.js','vendor/ocr/core/tesseract-core-simd-lstm.wasm.js','vendor/ocr/core/tesseract-core-lstm.wasm.js','vendor/ocr/lang/deu.traineddata.gz'];
self.addEventListener('install',e=>{e.waitUntil((async()=>{const c=await caches.open(C);await c.addAll(CORE);try{await c.addAll(OCR)}catch{}})());self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C).map(x=>caches.delete(x)))).then(()=>self.clients.claim()))});
// Teilen aus anderen Apps (Android): nur auf dem Gerät zwischenlagern, die App holt es ab und löscht es
async function shareIn(q){try{const f=await q.formData(),L=[];for(const x of f.getAll('files').slice(0,5))if(x&&x.size&&x.size<40e6)L.push({name:x.name,type:x.type,buf:await x.arrayBuffer()});await put('share',{at:Date.now(),files:L,title:f.get('title')||'',text:f.get('text')||'',url:f.get('url')||''})}catch{}return Response.redirect('./#geteilt',303)}
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method==='POST'&&u.origin===location.origin&&u.pathname.endsWith('/teilen')){e.respondWith(shareIn(e.request));return}
 if(e.request.method!=='GET'||u.origin!==location.origin)return;
 const big=u.pathname.includes('/vendor/');
 // Große Dateien: erst Cache (ändern sich nie), sonst erst Netz (damit Updates sofort ankommen), Fallback Cache
 e.respondWith(big?caches.match(e.request).then(r=>r||fetch(e.request).then(n=>{const cp=n.clone();caches.open(C).then(c=>c.put(e.request,cp));return n}))
  :net(e.request))});
// Netz zuerst; antwortet es nicht binnen 3 Sekunden (schlechtes Netz im Notfall), sofort die gespeicherte Fassung
async function net(q){const old=()=>caches.match(q,{ignoreSearch:true}).then(r=>r||(q.mode==='navigate'?caches.match('index.html'):undefined));
 const n=fetch(q).then(r=>{if(r.ok){const cp=r.clone();caches.open(C).then(c=>c.put(q,cp))}return r});
 try{const r=await Promise.race([n,new Promise((_,x)=>setTimeout(()=>x(0),3000))]);if(r.ok)return r;return (await old())||r}catch{return (await old())||n}}

/* ---- Hintergrund: App-Dateien und verschlüsselte Daten auffrischen (Android/Chrome, wenn installiert) ---- */
const idb=(n='zuhause')=>new Promise((res,rej)=>{const r=indexedDB.open(n,1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)});
const get=async(k,n)=>{const d=await idb(n);return new Promise(res=>{const q=d.transaction('kv').objectStore('kv').get(k);q.onsuccess=()=>res(q.result);q.onerror=()=>res(null)})};
const put=async(k,v)=>{const d=await idb();return new Promise(res=>{const t=d.transaction('kv','readwrite');t.objectStore('kv').put(v,k);t.oncomplete=()=>res();t.onerror=()=>res()})};
const unb64=s=>Uint8Array.from(atob(String(s).replace(/\s/g,'')),c=>c.charCodeAt(0));
async function bgRefresh(){
 try{const c=await caches.open(C);await c.addAll(CORE)}catch{}
 // Daten nur, wenn das Gerät ohne Sperre eingerichtet ist (sonst liegt der Schlüssel nirgends offen – Absicht)
 const v=await get('vault'),bg=await get('bg'),tok=await get('tok');if(!v||v.mode!=='plain'||!bg||!tok)return;
 const token=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:tok.subarray(0,12),additionalData:new TextEncoder().encode('token')},v.k,tok.subarray(12)));
 const api=p=>fetch('https://api.github.com/repos/'+bg.repo+p,{cache:'no-store',headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json'}}).then(r=>{if(!r.ok)throw 0;return r.json()});
 const t=await api('/git/trees/'+bg.branch+'?recursive=1'),m={};for(const x of t.tree)if(x.type==='blob')m[x.path]=x.sha;
 for(const[col,p]of Object.entries(bg.paths||{})){const sha=m[p];if(!sha)continue;const cur=await get('c:'+col);if(cur&&(cur.pending||cur.sha===sha))continue;
  const b=await api('/git/blobs/'+sha);await put('c:'+col,{sha,bytes:unb64(b.content)})}
 await put('bgAt',Date.now())}
self.addEventListener('periodicsync',e=>{if(e.tag==='zz-sync')e.waitUntil(bgRefresh().catch(()=>{}))});

/* ---- Benachrichtigungen: Inhalt wird erst hier auf dem Gerät entschlüsselt ---- */
self.addEventListener('push',e=>{e.waitUntil((async()=>{let d={},n={t:'Zuhause',b:'Es gibt Neues in eurem Haushalt.',u:'./'};
 try{d=e.data?e.data.json():{}}catch{}
 try{if(d.v===1){const h=await get('home'),k=await get('pushk',h&&/^[a-z0-9]{4,12}$/.test(h)?'zuhause-'+h:'zuhause');const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(d.iv)},k,unb64(d.ct));n={...n,...JSON.parse(new TextDecoder().decode(pt))}}else if(d.t)n={...n,...d}}catch{}
 await self.registration.showNotification(n.t,{body:n.b,tag:n.tag||undefined,renotify:!!n.tag,data:{u:n.u||'./'},icon:'icons/icon-192.png',badge:'icons/icon-192.png'})})())});
self.addEventListener('notificationclick',e=>{e.notification.close();const n=new URL(e.notification.data?.u||'./',self.registration.scope);n.searchParams.set('raum','0');const u=n.href;
 e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(L=>{for(const c of L)if(c.url.startsWith(self.registration.scope)&&'focus' in c){c.navigate?.(u).catch(()=>{});return c.focus()}return clients.openWindow(u)}))});
