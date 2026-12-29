/* Benachrichtigungen anzeigen und öffnen. Der Inhalt wird erst hier auf dem Gerät entschlüsselt.
   Läuft an zwei Stellen: eingebunden in sw.js (erster Raum mit Benachrichtigungen) und für jeden weiteren Raum
   eigenständig unter r/<Raum>/, weil jeder Raum einen eigenen Absender-Schlüssel und damit eine eigene Anmeldung braucht. */
{const mr=/\/r\/([a-z0-9]{1,12})\/$/.exec(new URL(self.registration.scope).pathname),RID=/^[a-z0-9]{4,12}$/;
const get=(k,n)=>new Promise(res=>{const r=indexedDB.open(n,1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onerror=()=>res(null);r.onsuccess=()=>{try{const q=r.result.transaction('kv').objectStore('kv').get(k);q.onsuccess=()=>res(q.result);q.onerror=()=>res(null)}catch{res(null)}}});
const u8=s=>Uint8Array.from(atob(String(s).replace(/\s/g,'')),c=>c.charCodeAt(0));
const raum=async()=>{if(mr)return RID.test(mr[1])?mr[1]:'';let h=await get('pushmain','zuhause');if(h==null)h=await get('home','zuhause');return h&&RID.test(h)?h:''};
const auf=async(k,d)=>JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:u8(d.iv)},k,u8(d.ct))));
self.addEventListener('push',e=>{e.waitUntil((async()=>{let d={},n={t:'Zuhause',b:'Es gibt Neues in eurem Haushalt.',u:'./'};const r=await raum(),db=r?'zuhause-'+r:'zuhause';
 try{d=e.data?e.data.json():{}}catch{}
 try{if(d.v===1)n={...n,...await auf(await get('pushk',db),d)};
  else if(d.v===2){n={t:'💬 Neue Nachricht',b:'In einer eigenen Unterhaltung. Zum Lesen öffnen.',u:'./#chat',tag:'dm'};if(/^[a-z0-9]{8,32}$/.test(d.c))n={...n,...await auf(await get('dmp:'+d.c,db),d)}}
  else if(d.t)n={...n,...d}}catch{}
 await self.registration.showNotification(n.t,{body:n.b,tag:n.tag||undefined,renotify:!!n.tag,data:{u:n.u||'./',r},icon:new URL('icons/icon-192.png',self.location).href,badge:new URL('icons/icon-192.png',self.location).href})})())});
self.addEventListener('notificationclick',e=>{e.notification.close();const base=new URL('./',self.location).href,D=e.notification.data||{};let n;try{n=new URL(D.u||'./',base)}catch{n=new URL(base)}if(!n.href.startsWith(base))n=new URL(base);
 n.searchParams.set('raum',D.r||'e');const u=n.href;
 e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(async L=>{for(const c of L)if(c.url.startsWith(base)&&'focus' in c){let ok=false;try{ok=!!await c.navigate(u)}catch{}if(!ok)c.postMessage({zzgo:u});return c.focus()}return clients.openWindow(u)}))})}
