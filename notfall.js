/* Notfallmodus – eigenständig: läuft ohne Internet, ohne Anmeldung und ohne Zugriff auf Haushaltsdaten.
   Geräte verbinden sich direkt im selben WLAN/Hotspot (WebRTC, kein Server). Nachrichten werden in der Gruppe
   von Gerät zu Gerät weitergereicht und wandern auch per QR-Code von Handy zu Handy. */
'use strict';{
const $=q=>document.querySelector(q),te=new TextEncoder(),td=new TextDecoder(),KEYN='nf';
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rid=n=>[...crypto.getRandomValues(new Uint8Array(n))].map(b=>b.toString(16).padStart(2,'0')).join('');
const b64=u=>{let s='';for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode(...u.subarray(i,i+8192));return btoa(s)},un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const read=k=>{try{return JSON.parse(localStorage.getItem(k)||'null')}catch{return null}};
let D=Object.assign({me:null,g:null,msgs:{},ppl:{},plan:null,on:0},read(KEYN)||{});
const keep=()=>{const o=read(KEYN);if(o?.plan)D.plan=o.plan;try{localStorage.setItem(KEYN,JSON.stringify(D))}catch{say('Speicher nicht verfügbar. Beim Schließen gehen Nachrichten verloren.')}};
let tT;function say(x){const t=$('#t');t.textContent=x;t.classList.remove('h');clearTimeout(tT);tT=setTimeout(()=>t.classList.add('h'),4500)}
const hm=t=>new Date(t).toLocaleString('de-DE',{weekday:'short',hour:'2-digit',minute:'2-digit'});
const CAN={sec:!!(window.isSecureContext&&crypto.subtle),rtc:!!window.RTCPeerConnection,mic:!!navigator.mediaDevices?.getUserMedia};
const FILEMODE=location.protocol!=='https:'&&location.protocol!=='http:';

/* ---- Kodierung: JSON → gepackt → Text (für QR) ---- */
async function pipe(u,s){return new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(s)).arrayBuffer())}
async function pack(o){const u=te.encode(JSON.stringify(o));if(window.CompressionStream)try{return 'z'+b64(await pipe(u,new CompressionStream('deflate-raw')))}catch{}return 'r'+b64(u)}
async function unpack(s){s=s.trim();const u=un64(s.slice(1));if(u.length>2e6)throw 0;return JSON.parse(td.decode(s[0]==='z'?await pipe(u,new DecompressionStream('deflate-raw')):u))}
let GK=null,GKs='';
async function gkey(){if(!D.g)return null;if(GKs!==D.g.k){GK=await crypto.subtle.importKey('raw',un64(D.g.k),'AES-GCM',false,['encrypt','decrypt']);GKs=D.g.k}return GK}
async function seal(o){const iv=crypto.getRandomValues(new Uint8Array(12)),c=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},await gkey(),te.encode(JSON.stringify(o))));const r=new Uint8Array(12+c.length);r.set(iv);r.set(c,12);return b64(r)}
async function open_(s){const u=un64(s);return JSON.parse(td.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:u.subarray(0,12)},await gkey(),u.subarray(12))))}

/* ---- Gruppe & Nachrichten ---- */
function needMe(){if(D.me)return true;const n=prompt('Dein Name (sieht die Gruppe):')?.trim();if(!n)return false;D.me={id:rid(6),n:n.slice(0,40)};keep();return true}
function touch(o={}){if(!D.me||!D.g)return;const p=D.ppl[D.me.id]={...(D.ppl[D.me.id]||{}),n:D.me.n,...o,u:Date.now()};keep();cast({t:'p',id:D.me.id,p})}
function newGroup(){if(!needMe())return false;if(!D.g){D.g={id:rid(6),n:'Notfallgruppe',k:b64(crypto.getRandomValues(new Uint8Array(32)))};D.msgs={};D.ppl={};touch({st:'dabei'})}return true}
const S1=(s,n)=>String(s??'').slice(0,n);
const cleanP=p=>({n:S1(p.n,40),tel:S1(p.tel,30).replace(/[^\d+ ()/-]/g,''),st:S1(p.st,60),u:Math.min(+p.u||0,Date.now()+864e5)});
const cleanM=m=>({ts:Math.min(+m.ts||0,Date.now()+864e5),by:S1(m.by,20),n:S1(m.n,40),x:S1(m.x,600),k:S1(m.k,10)});
const okId=i=>/^[0-9a-f]{8,24}$/.test(i);
function take(ms,ps){let c=0;for(const[id,m]of Object.entries(ms||{}))if(okId(id)&&!D.msgs[id]&&m){D.msgs[id]=cleanM(m);c++}
 for(const[id,p]of Object.entries(ps||{}))if(okId(id)&&id!==D.me?.id&&p&&(+p.u||0)>(D.ppl[id]?.u||0)){D.ppl[id]=cleanP(p);c++}
 const ids=Object.keys(D.msgs);if(ids.length>800)ids.sort((a,b)=>D.msgs[a].ts-D.msgs[b].ts).slice(0,ids.length-800).forEach(i=>delete D.msgs[i]);
 if(c){keep();draw();}return c}
function post(x,k=''){if(!newGroup())return;const id=rid(8),m={ts:Date.now(),by:D.me.id,n:D.me.n,x:S1(x,600),k};D.msgs[id]=m;keep();cast({t:'m',m:{[id]:m}});draw()}
function status(s){if(!newGroup())return;touch({st:s});post(s,'st')}

/* ---- Verbindungen (Mesh): jede:r mit jede:r, vermittelt über bereits Verbundene ---- */
const P=new Map(),seen=new Set();let mic=null,talk=false,lock=null;
const mark=i=>{seen.add(i);if(seen.size>4000)seen.delete(seen.values().next().value)};
async function micOn(){if(mic||!CAN.mic)return mic;try{mic=await navigator.mediaDevices.getUserMedia({audio:{echoCancellation:true,noiseSuppression:true}});mic.getAudioTracks().forEach(t=>t.enabled=talk)}catch{mic=null;say('Ohne Mikrofon: Du kannst hören und schreiben, aber nicht sprechen.')}
 try{lock=await navigator.wakeLock?.request('screen')}catch{}return mic}
// SDP kürzen: nur Opus, nur direkte UDP-Adressen – passt so in einen QR-Code
function slim(sdp){const L=sdp.split(/\r?\n/).filter(Boolean),op=L.find(l=>/^a=rtpmap:\d+ opus/i.test(l))?.match(/:(\d+)/)?.[1];let au=false,nc=0;const out=[];
 for(let l of L){if(l.startsWith('m=')){au=l.startsWith('m=audio');nc=0;if(au&&op)l=l.replace(/^(m=audio \d+ \S+) .*/,'$1 '+op)}
  if(/^a=(extmap|ssrc|msid-semantic|rtcp-rsize|rtcp:|extmap-allow-mixed)/.test(l))continue;
  if(au&&op&&/^a=(rtpmap|fmtp|rtcp-fb):/.test(l)&&!l.startsWith(`a=rtpmap:${op} `)&&!l.startsWith(`a=fmtp:${op} `))continue;
  if(l.startsWith('a=candidate:')){if(!/ udp /i.test(l)||!/ typ host/.test(l)||++nc>5)continue;l=l.replace(/ generation.*| ufrag.*| network-.*/,'')}out.push(l)}return out.join('\r\n')+'\r\n'}
function mk(rid_,name){const pc=new RTCPeerConnection({iceServers:[]}),o={pc,dc:null,id:rid_||null,n:name||'',ok:false,k:rid(4)};
 const tr=mic?.getAudioTracks()[0];if(tr)pc.addTrack(tr,mic);
 pc.ontrack=e=>{let a=o.a;if(!a){a=o.a=document.createElement('audio');a.autoplay=true;a.setAttribute('playsinline','');$('#au').append(a)}a.srcObject=e.streams[0]||new MediaStream([e.track]);a.play?.().catch(()=>{o.mute=true;draw()})};
 pc.onconnectionstatechange=()=>{if(['failed','closed'].includes(pc.connectionState))gone(o);else if(pc.connectionState==='disconnected')setTimeout(()=>pc.connectionState==='disconnected'&&gone(o),9000)};
 pc.ondatachannel=e=>wire(o,e.channel);return o}
function gone(o){if(o.dead)return;o.dead=true;try{o.pc.close()}catch{}o.a?.remove();if(o.id&&P.get(o.id)===o){P.delete(o.id);say((o.n||'Ein Gerät')+' ist nicht mehr verbunden.');draw()}}
const gathered=pc=>pc.iceGatheringState==='complete'?Promise.resolve():new Promise(r=>{const t=setTimeout(r,2500);pc.addEventListener('icegatheringstatechange',()=>{if(pc.iceGatheringState==='complete'){clearTimeout(t);r()}})});
async function offer(rid_,name){const o=mk(rid_,name);if(!mic)o.pc.addTransceiver('audio',{direction:'recvonly'});wire(o,o.pc.createDataChannel('n'));await o.pc.setLocalDescription(await o.pc.createOffer());await gathered(o.pc);return o}
async function answer(sdp,rid_,name){const o=mk(rid_,name);await o.pc.setRemoteDescription({type:'offer',sdp});await o.pc.setLocalDescription(await o.pc.createAnswer());await gathered(o.pc);return o}
function wire(o,dc){o.dc=dc;dc.onopen=()=>hello(o);dc.onclose=()=>gone(o);let q=Promise.resolve();dc.onmessage=e=>{q=q.then(()=>got(o,e.data)).catch(()=>{})}}
async function tx(o,m){try{if(o.dc?.readyState==='open')o.dc.send(await seal(m))}catch{}}
async function cast(m,not){if(!P.size)return;m.i=m.i||rid(8);mark(m.i);for(const o of P.values())if(o!==not)await tx(o,m)}
// Handschlag: Nur wer den Gruppenschlüssel hat, kann hier etwas Lesbares schicken
const hello=o=>tx(o,{t:'hi',id:D.me.id,n:D.me.n});
async function got(o,raw){if(typeof raw!=='string'||raw.length>4e5)return;let m;try{m=await open_(raw)}catch{return}
 if(m.t==='hi'){if(!okId(m.id)||m.id===D.me.id)return gone(o);const old=P.get(m.id);if(old&&old!==o){if(old.pc.connectionState==='connected'&&old.ok)return gone(o);gone(old)}
  o.id=m.id;o.n=S1(m.n,40);o.ok=true;const others=[...P.keys()].filter(i=>i!==m.id);P.set(m.id,o);navigator.vibrate?.(60);
  if(o.first){o.first();o.first=null}
  await tx(o,{t:'peers',l:others});for(let ids=Object.keys(D.msgs),i=0;i<ids.length;i+=40)await tx(o,{t:'m',i:rid(8),m:Object.fromEntries(ids.slice(i,i+40).map(k=>[k,D.msgs[k]]))});
  for(const[id,p]of Object.entries(D.ppl))await tx(o,{t:'p',i:rid(8),id,p});say(o.n+' ist verbunden.');draw();return}
 if(!o.ok)return;
 if(m.t==='peers'){for(const id of(m.l||[]).slice(0,12))if(okId(id)&&id!==D.me.id&&!P.has(id)){const c=await offer(id,'');cast({t:'sig',to:id,from:D.me.id,n:D.me.n,o:c.k,k:'offer',s:slim(c.pc.localDescription.sdp)});WAIT.set(c.k,c);setTimeout(()=>{if(WAIT.delete(c.k)&&!c.ok)gone(c)},30000)}return}
 if(m.i){if(seen.has(m.i))return;mark(m.i)}
 if(m.t==='sig'){if(m.to!==D.me.id)return cast(m,o);if(m.k==='offer'){if(P.has(m.from))return;const c=await answer(m.s,m.from,S1(m.n,40));cast({t:'sig',to:m.from,from:D.me.id,n:D.me.n,o:m.o,k:'answer',s:slim(c.pc.localDescription.sdp)})}
  else{const c=WAIT.get(m.o);if(c&&c.id===m.from){WAIT.delete(m.o);await c.pc.setRemoteDescription({type:'answer',sdp:m.s})}}return}
 if(m.t==='m'){if(take(m.m)){const l=Object.values(m.m).at(-1);if(l&&l.by!==D.me.id&&Object.keys(m.m).length===1){navigator.vibrate?.([80,60,80]);say(S1(l.n,40)+': '+S1(l.x,120))}}cast(m,o)}
 if(m.t==='p'){take(null,{[m.id]:m.p});cast(m,o)}
 if(m.t==='talk'){TALK[m.id]=m.on?S1(m.n,40):'';if(tab==='funk')ptxt();cast(m,o)}}
const WAIT=new Map(),TALK={};
function speak(on){if(talk===on)return;talk=on;mic?.getAudioTracks().forEach(t=>t.enabled=on);$('#ptt')?.classList.toggle('on',on);if(on)navigator.vibrate?.(30);cast({t:'talk',id:D.me.id,n:D.me.n,on});ptxt()}
function ptxt(){const e=$('#wer');if(!e)return;const w=Object.values(TALK).filter(Boolean);e.textContent=talk?'Du sprichst.':w.length?w.join(', ')+' spricht …':'Alle hören zu.'}

/* ---- QR zeigen und lesen (lange Inhalte laufen als Bilderfolge) ---- */
let qT=null,cam=null;
function qrShow(box,s){clearInterval(qT);const N=620,n=Math.ceil(s.length/N),id=rid(2);let i=0;const cv=document.createElement('canvas');box.replaceChildren(cv);
 const f=()=>{const q=qrcode(0,'L');q.addData(`NF|${id}|${i}|${n}|`+s.slice(i*N,i*N+N),'Byte');q.make();const c=q.getModuleCount(),z=5,m=4;cv.width=cv.height=(c+2*m)*z;const x=cv.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,cv.width,cv.height);x.fillStyle='#000';for(let r=0;r<c;r++)for(let k=0;k<c;k++)if(q.isDark(r,k))x.fillRect((k+m)*z,(r+m)*z,z,z);i=(i+1)%n};f();if(n>1)qT=setInterval(f,380)}
function camOff(){cam?.getTracks().forEach(t=>t.stop());cam=null}
async function qrScan(box,cb,info){const v=document.createElement('video');v.muted=true;v.setAttribute('playsinline','');box.replaceChildren(v);const parts={};
 try{camOff();cam=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment',width:{ideal:1280}}});v.srcObject=cam;await v.play()}catch{box.innerHTML='<p>Keine Kamera verfügbar. Bitte unten den Text einfügen.</p>';return}
 const c=document.createElement('canvas'),x=c.getContext('2d',{willReadFrequently:true}),mine=cam;
 const loop=()=>{if(cam!==mine||!box.isConnected)return;if(v.videoWidth){const w=Math.min(800,v.videoWidth);c.width=w;c.height=w*v.videoHeight/v.videoWidth;x.drawImage(v,0,0,c.width,c.height);const r=jsQR(x.getImageData(0,0,c.width,c.height).data,c.width,c.height,{inversionAttempts:'dontInvert'});
   const m=r?.data.match(/^NF\|(\w+)\|(\d+)\|(\d+)\|(.*)$/s);if(m){const g=parts[m[1]]=parts[m[1]]||{};g[+m[2]]=m[4];const n=Math.min(+m[3],200),h=Object.keys(g).length;if(n>1&&info)info(h+' von '+n+' Teilen gelesen');if(h>=n){camOff();navigator.vibrate?.(80);cb(Array.from({length:n},(_,i)=>g[i]).join(''));return}}}
  setTimeout(()=>requestAnimationFrame(loop),90)};loop()}
const ov=h=>{const o=$('#ov');o.innerHTML=h+'<button class="f" data-a="zu" style="margin-top:12px">Schließen</button>';o.classList.remove('h');o.scrollTop=0;return o};
let pend=null;
function zu(){clearInterval(qT);camOff();$('#ov').classList.add('h');$('#ov').innerHTML='';if(pend&&!pend.ok)gone(pend);pend=null}
const TXT=s=>`<details><summary>Kamera geht nicht?</summary><p class="m" style="margin-top:8px">${s}</p><textarea id="raw" rows="3"></textarea><div class="w"><button class="s" data-a="rawcopy">Kopieren</button><button class="s" data-a="rawgo">Eingefügten Text nutzen</button></div></details>`;
let onRaw=null;
function useRaw(s,cb){onRaw=cb;const r=$('#raw');if(r)r.value=s||''}

/* Verbinden: 1. A zeigt Einladung, 2. B scannt und zeigt Antwort, 3. A scannt Antwort */
async function invite(){if(!CAN.sec||!CAN.rtc)return say('Dieser Browser kann hier keine Direktverbindung aufbauen.');if(!newGroup())return;const o=ov('<h2>1. Einladung zeigen</h2><p>Beide Handys müssen im selben WLAN oder Hotspot sein. Internet ist nicht nötig.</p><p id="qi" class="m">Wird vorbereitet …</p><div class="qr"></div><button class="p f" data-a="inv2">Weiter: Antwort scannen</button>'+TXT('Diesen Text aufs andere Handy bringen.')+'<p class="m">Zeig den Code nur Menschen, denen du vertraust. Wer ihn scannt, gehört zur Gruppe und kann mitlesen und mithören.</p>');
 await micOn();pend=await offer();const s=await pack({v:1,k:'inv',g:D.g,id:D.me.id,n:D.me.n,s:slim(pend.pc.localDescription.sdp)});pend.first=()=>{pend=null;zu();tab='funk';draw()};if(!o.querySelector('.qr'))return;$('#qi').textContent='Das andere Handy tippt auf „Beitreten“ und scannt:';qrShow(o.querySelector('.qr'),s);useRaw(s,null)}
function invite2(){clearInterval(qT);const p=pend;const o=$('#ov');pend=null;ov('<h2>2. Antwort scannen</h2><p>Halte die Kamera auf den Code des anderen Handys.</p><div id="cm"></div><p id="qi" class="m"></p>'+TXT('Antworttext vom anderen Handy hier einfügen.'));pend=p;
 const go=async s=>{try{const m=await unpack(s);if(m.k!=='ans')throw 0;$('#qi').textContent='Verbinde …';await p.pc.setRemoteDescription({type:'answer',sdp:m.s});setTimeout(()=>{if(!p.ok&&$('#qi'))$('#qi').textContent='Keine Verbindung. Sind beide im selben WLAN oder Hotspot? Manche Gäste-WLANs sperren Geräte voneinander ab.'},9000)}catch{say('Das ist kein Antwort-Code.');qrScan($('#cm'),go,t=>$('#qi').textContent=t)}};
 useRaw('',go);qrScan($('#cm'),go,t=>{$('#qi').textContent=t})}
function join(){if(!CAN.sec)return say('Beitreten geht nur in der installierten App.');if(!needMe())return;ov('<h2>Beitreten</h2><p>Scanne die Einladung auf dem anderen Handy.</p><div id="cm"></div><p id="qi" class="m"></p>'+TXT('Einladungstext hier einfügen.'));
 const go=async s=>{let m;try{m=await unpack(s)}catch{m=null}if(m?.k==='bun')return bundleIn(m);
  if(m?.k!=='inv'||!m.g||un64(m.g.k).length!==32||!okId(m.g.id)){say('Das ist keine Einladung.');return qrScan($('#cm'),go,t=>$('#qi').textContent=t)}
  if(D.g&&D.g.id!==m.g.id){if(!confirm('Du bist schon in einer anderen Gruppe. Wechseln? Die bisherigen Nachrichten werden auf diesem Handy gelöscht.'))return zu();[...P.values()].forEach(gone);D.msgs={};D.ppl={}}
  D.g={id:m.g.id,n:S1(m.g.n,40),k:m.g.k};GKs='';touch({st:'dabei'});if(!m.s){zu();tab='gruppe';draw();return say('Du bist in der Gruppe.')}
  await micOn();const c=await answer(m.s,okId(m.id)?m.id:null,S1(m.n,40)),a=await pack({v:1,k:'ans',s:slim(c.pc.localDescription.sdp)});c.first=()=>{pend=null;zu();tab='funk';draw()};
  pend=null;const o=ov(`<h2>Fast fertig</h2><p>${esc(S1(m.n,40))} scannt jetzt diesen Code:</p><div class="qr"></div>`+TXT('Diesen Text zurück aufs erste Handy bringen.'));pend=c;qrShow(o.querySelector('.qr'),a);useRaw(a,null)};
 useRaw('',go);qrScan($('#cm'),go,t=>{$('#qi').textContent=t})}
/* Nachrichten ohne jede Verbindung: per QR von Handy zu Handy tragen */
async function bundleOut(){if(!newGroup())return;const ids=Object.keys(D.msgs).sort((a,b)=>D.msgs[b].ts-D.msgs[a].ts).slice(0,60);const s=await pack({v:1,k:'bun',g:D.g.id,d:await seal({m:Object.fromEntries(ids.map(i=>[i,D.msgs[i]])),p:D.ppl})});
 const o=ov('<h2>Nachrichten weitergeben</h2><p>Das andere Handy tippt auf „Per QR empfangen“. Dafür braucht ihr kein WLAN. Der Code wechselt, bis alles gelesen ist.</p><div class="qr"></div>'+TXT('Diesen Text weitergeben.'));qrShow(o.querySelector('.qr'),s);useRaw(s,null)}
async function bundleIn(m){if(!D.g||m.g!==D.g.id){zu();return say('Diese Nachrichten gehören zu einer anderen Gruppe. Lass dich erst einladen.')}try{const d=await open_(m.d);const n=take(d.m,d.p);zu();tab='gruppe';draw();say(n?n+' neue Einträge übernommen.':'Alles war schon da.');cast({t:'m',m:d.m});for(const[id,p]of Object.entries(d.p||{}))cast({t:'p',id,p})}catch{say('Konnte nicht gelesen werden.')}}
async function inviteOnly(){if(!newGroup())return;const s=await pack({v:1,k:'inv',g:D.g,id:D.me.id,n:D.me.n});const o=ov('<h2>In die Gruppe aufnehmen</h2><p>Das andere Handy tippt auf „Beitreten“. Dafür braucht ihr kein WLAN.</p><div class="qr"></div>'+TXT('Diesen Text weitergeben.')+'<p class="m">Wer den Code scannt, gehört zur Gruppe. Zeig ihn nur Menschen, denen du vertraust.</p>');qrShow(o.querySelector('.qr'),s);useRaw(s,null)}

// Entfernung (Luftlinie) und Himmelsrichtung von a nach b; a,b = {la,lo}
function geoTo(a,b){const R=Math.PI/180,x=(b.lo-a.lo)*R,p=a.la*R,q=b.la*R,h=Math.sin((q-p)/2)**2+Math.cos(p)*Math.cos(q)*Math.sin(x/2)**2,km=12742*Math.asin(Math.min(1,Math.sqrt(h))),w=(Math.atan2(Math.sin(x)*Math.cos(q),Math.cos(p)*Math.sin(q)-Math.sin(p)*Math.cos(q)*Math.cos(x))/R+360)%360;
 return {km,dir:['Norden','Nordosten','Osten','Südosten','Süden','Südwesten','Westen','Nordwesten'][Math.round(w/45)%8]}}
function geoTxt(a,b){const{km,dir}=geoTo(a,b);if(km<.05)return 'hier';const m=Math.max(1,Math.round(km*1.3/4.5*60)),z=m<60?'ca. '+Math.max(5,Math.round(m/5)*5)+' Min.':'ca. '+(Math.round(m/30)/2).toLocaleString('de-DE')+' Std.';
 return (km<1?Math.round(km*100)*10+' m':(km<10?Math.round(km*10)/10:Math.round(km)).toLocaleString('de-DE')+' km')+' nach '+dir+' · '+z+' zu Fuß'}
let POS=null,POSt='';const IOS=/iphone|ipad|ipod/i.test(navigator.userAgent)||(/mac/i.test(navigator.platform||'')&&navigator.maxTouchPoints>1);
function ortPos(){if(!navigator.geolocation)return say('Kein Standort verfügbar.');POSt='Standort wird gesucht. Am besten draußen, ohne Netz kann es ein paar Minuten dauern.';draw();navigator.geolocation.getCurrentPosition(p=>{POS={la:p.coords.latitude,lo:p.coords.longitude};POSt='Von deinem Standort um '+new Date().toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'})+' Uhr (auf etwa '+Math.round(p.coords.accuracy)+' m genau)';draw()},()=>{POSt='Standort nicht gefunden oder nicht erlaubt.';draw()},{enableHighAccuracy:true,timeout:180000,maximumAge:30000})}
// Organic Maps: Weg zu Fuß, wenn der eigene Standort bekannt ist, sonst Markierung (Schnittstelle laut omaps.app/api)
const EU=encodeURIComponent,LL=x=>(+x.la).toFixed(5)+','+(+x.lo).toFixed(5);
const omL=x=>POS?`om://route?sll=${LL(POS)}&saddr=${EU('Hier')}&dll=${LL(x)}&daddr=${EU(x.n)}&type=pedestrian`:`om://map?v=1&ll=${LL(x)}&n=${EU(x.n)}`;
// Karten-App: einmal wählen, gilt dann auch in der Haushalts-App auf diesem Gerät
const KN={om:'Organic Maps',std:IOS?'Apple Karten':'Standard-Karte'};let KMv;
function KM(){if(KMv===undefined)try{KMv=localStorage.getItem('nfmap')||''}catch{KMv=''}return KN[KMv]?KMv:''}
const stdL=x=>IOS?`maps://?daddr=${LL(x)}&dirflg=w`:`geo:${LL(x)}?q=${LL(x)}(${EU(x.n)})`,mapL=(x,k)=>k==='om'?omL(x):stdL(x);
const mapBtn=(x,i)=>KM()?`<a class="b s p" href="${mapL(x,KM())}">${KM()==='om'&&POS?'Weg':'Öffnen'} in ${KN[KM()]}</a>`:`<button class="s p" data-a="kmap" data-i="${i}">Auf Karte öffnen</button>`;
function mapPick(i){const x=i==null?null:D.plan.places[+i];ov(`<h2>Welche Karten-App?</h2><p>Sie muss installiert sein. Deine Wahl wird auf diesem Gerät gemerkt.</p><div class="w">${['om','std'].map(k=>x?`<a class="b" data-kset="${k}" href="${mapL(x,k)}">${KN[k]}</a>`:`<button data-kset="${k}">${KN[k]}</button>`).join('')}</div>`)}
document.addEventListener('click',e=>{const b=e.target.closest('[data-kset]');if(!b)return;KMv=b.dataset.kset;try{localStorage.setItem('nfmap',KMv)}catch{}setTimeout(()=>{zu();draw()},300)});
function ortH(){const L=(D.plan?.places||[]);if(!L.length)return '';const ho=L.find(x=>x.home&&x.la!=null),a=POS||ho,ll=LL,G=L.filter(x=>x.la!=null);
 return `<section><h2>Unsere Orte</h2><p class="m">${esc(POSt||(ho?'Von zu Hause aus gerechnet.':'Tipp auf „Von hier aus“ für Entfernung und Richtung.'))}</p><div class="w"><button class="s" data-a="ortpos">Von hier aus</button>${G.length>1&&KM()!=='std'?`<a class="b s" href="om://map?v=1${G.map(x=>`&ll=${ll(x)}&n=${EU(x.n)}`).join('')}">Alle in Organic Maps</a>`:''}</div>${L.map(x=>`<div class="l" style="margin-top:10px"><b>${esc(x.n)}</b>${x.adr?'<br>'+esc(x.adr):''}${x.la==null?'':`${a&&a!==x?`<br>${geoTxt(a,x)}`:''}<div class="w" style="margin:8px 0 0">${mapBtn(x,L.indexOf(x))}<button class="s" data-a="ortcopy" data-g="${ll(x)}">Lage kopieren</button></div>`}</div>`).join('')}<p class="m">Entfernung ist Luftlinie, die Gehzeit geschätzt. Für den Weg muss in der Karten-App eine Offline-Karte geladen sein. Norden zeigt die Kompass-App.</p>${KM()?`<button class="s" data-a="kmap">Karten-App: ${KN[KM()]} – ändern</button>`:''}</section>`}

/* ---- Standort, Licht, Ton ---- */
function geo(cb){if(!navigator.geolocation)return say('Kein Standort verfügbar.');say('Standort wird gesucht. Ohne Netz kann das draußen ein paar Minuten dauern.');navigator.geolocation.getCurrentPosition(p=>cb(p.coords.latitude.toFixed(5)+', '+p.coords.longitude.toFixed(5)+' (± '+Math.round(p.coords.accuracy)+' m)'),()=>say('Standort nicht gefunden oder nicht erlaubt.'),{enableHighAccuracy:true,timeout:180000,maximumAge:60000})}
let lT=null;function lamp(sos){const l=$('#lamp');l.classList.remove('h');clearTimeout(lT);navigator.wakeLock?.request('screen').catch(()=>{});if(!sos){l.style.background='#fff';return}
 const u=300,seq=[];for(const c of'... --- ...'.replace(/ /g,'|')){if(c==='|')seq.push([0,2]);else{seq.push([1,c==='.'?1:3]);seq.push([0,1])}}seq.push([0,7]);let i=0;const st=()=>{const[on,n]=seq[i++%seq.length];l.style.background=on?'#fff':'#000';lT=setTimeout(st,n*u)};st()}
let ac=null;function tone(){if(ac){ac.close();ac=null;return draw()}const C=window.AudioContext||window.webkitAudioContext;ac=new C();const g=ac.createGain(),o=ac.createOscillator();o.type='square';o.frequency.value=3100;g.gain.value=0;o.connect(g).connect(ac.destination);o.start();for(let k=0;k<60;k++)for(let j=0;j<3;j++){const t=ac.currentTime+k*4+j*.8;g.gain.setValueAtTime(.9,t);g.gain.setValueAtTime(0,t+.5)}draw()}

/* ---- Weitergeben: eine einzige Datei, die ohne Internet verschickt werden kann ---- */
async function oneFile(){const g=async f=>(await fetch(f)).text(),[h,q,j,n]=await Promise.all(['notfall.html','vendor/qrcode.min.js','vendor/jsqr.min.js','notfall.js'].map(g)),safe=x=>x.replace(/<\/script/gi,'<\\/script');
 return new File([h.replace(/<link rel="(manifest|apple-touch-icon)"[^>]*>/g,'').replace(/content="default-src 'self'[^"]*"/,`content="default-src 'none'; img-src blob: data:; media-src blob: mediastream:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"`).replace(/<script src="vendor\/qrcode[\s\S]*notfall\.js"><\/script>/,()=>[q,j,n].map(x=>'<script>'+safe(x)+'</scr'+'ipt>').join('\n'))],'Notfallmodus.html',{type:'text/html'})}
let FILE=null;
async function shareFile(){if(FILEMODE)return say('Schick einfach die Datei weiter, die du selbst bekommen hast.');try{FILE=FILE||await oneFile();if(navigator.canShare?.({files:[FILE]})){try{return await navigator.share({files:[FILE],title:'Notfallmodus'})}catch(e){if(e.name==='AbortError')return}}const a=document.createElement('a');a.href=URL.createObjectURL(FILE);a.download=FILE.name;a.click();say('Datei gespeichert. Jetzt per AirDrop, Quick Share, Bluetooth oder Stick weitergeben.')}catch{say('Datei konnte nicht erstellt werden.')}}
function addrQR(){const u=new URL('notfall.html',location.href).href.split('#')[0],o=ov(`<h2>Solange es Internet gibt</h2><p>Mit der normalen Kamera scannen, dann „Zum Home-Bildschirm“ hinzufügen und <b>von dort einmal öffnen</b>. Ab dann läuft der Notfallmodus ohne Internet.</p><div class="qr"></div><p class="m" style="overflow-wrap:anywhere">${esc(u)}</p>`);const cv=document.createElement('canvas');const q=qrcode(0,'M');q.addData(u);q.make();const c=q.getModuleCount(),z=8;cv.width=cv.height=(c+8)*z;const x=cv.getContext('2d');x.fillStyle='#fff';x.fillRect(0,0,cv.width,cv.height);x.fillStyle='#000';for(let r=0;r<c;r++)for(let k=0;k<c;k++)if(q.isDark(r,k))x.fillRect((k+4)*z,(r+4)*z,z,z);o.querySelector('.qr').append(cv)}
async function check(){const miss=[];try{for(const f of['notfall.html','notfall.js','vendor/qrcode.min.js','vendor/jsqr.min.js'])if(!await caches.match(f))miss.push(f)}catch{miss.push('Speicher')}return !miss.length&&!!navigator.serviceWorker?.controller}

/* ---- Oberfläche ---- */
let tab='hilfe',ready=null;const GUIDE=[...$('#m').children].map(x=>x.outerHTML);
const LIST=()=>Object.entries(D.msgs).sort((a,b)=>b[1].ts-a[1].ts);
const tel=t=>String(t||'').replace(/[^\d+]/g,'');
function planH(){const p=D.plan;if(!p)return '';const r=[['Treffpunkt',p.treff],['Uhrzeit',p.zeit],['Kontakt außerhalb',p.kontakt]].filter(x=>x[1]);
 return `<section><h2>Unsere Absprachen</h2>${r.map(([a,b])=>`<div class="l"><small>${a}</small>${esc(b)}</div>`).join('')||'<p class="m">Noch keine eingetragen. In der App unter Mehr → Notfall.</p>'}${(p.ppl||[]).filter(x=>x.tel).map(x=>`<div class="l"><small>${esc(x.n)}</small><div class="w" style="margin:6px 0 0"><a class="b s" href="tel:${tel(x.tel)}">Anrufen</a><a class="b s" href="sms:${tel(x.tel)}">SMS</a> <span style="align-self:center">${esc(x.tel)}</span></div></div>`).join('')}${p.emerg?`<div class="l" style="white-space:pre-wrap"><small>Notfall-Infos</small>${esc(p.emerg)}</div>`:''}${(p.pets||[]).map(x=>`<div class="l"><small>${esc(x.n)}</small>${esc(x.x)}</div>`).join('')}</section>`}
const msgs=()=>LIST().slice(0,60).map(([,m])=>`<div class="l"><small>${esc(m.n)} · ${hm(m.ts)}</small>${esc(m.x)}</div>`).join('')||'<p class="m">Noch nichts geschrieben.</p>';
function V(){
 if(tab==='hilfe')return GUIDE[0]+`<section><h2>Den anderen Bescheid geben</h2><div class="r"><button class="g" data-a="ok">Ich bin okay</button><button class="p" data-a="hilfe">Ich brauche Hilfe</button><button data-a="weg">Ich bin unterwegs</button><button data-a="geo">Mein Standort</button></div><p class="m">Geht an deine Notfallgruppe, sobald ein Handy in Reichweite ist. Als SMS geht es auch ohne Internet.</p></section>`+planH()+ortH()+GUIDE.slice(1).join('');
 if(tab==='gruppe'){const pp=Object.entries(D.ppl);return `<section><h2>Wer dabei ist</h2><p class="m">Nachbarn, Freunde, Besuch: Die Notfallgruppe ist unabhängig vom Haushalt. Niemand hier sieht Geld, Verträge oder andere Daten aus eurer App.</p>${pp.map(([id,p])=>`<div class="l"><small>${esc(p.st||'')} · ${hm(p.u)}${P.has(id)?' · verbunden':''}</small>${esc(p.n)}${id===D.me?.id?' (du)':''}${p.tel?` · <a href="tel:${tel(p.tel)}" style="color:inherit">${esc(p.tel)}</a>`:''}</div>`).join('')}
  <div class="w" style="margin-top:12px"><button class="p" data-a="aufnehmen">Person aufnehmen</button><button data-a="join">Beitreten</button>${D.g?'<button data-a="tel">Meine Nummer zeigen</button>':''}</div></section>
  <section><h2>Nachrichten</h2><form id="mf"><textarea id="mx" rows="2" maxlength="600" aria-label="Nachricht" placeholder="z. B. Wir haben Wasser und einen Gaskocher, uns fehlen Batterien"></textarea><button class="p f">Senden</button></form><p class="m" style="margin-top:8px">${P.size?P.size+' Handy'+(P.size>1?'s':'')+' direkt verbunden.':'Gerade ist kein Handy verbunden. Nachrichten bleiben hier, bis ihr euch verbindet oder den QR-Code scannt.'}</p><div class="w"><button class="s" data-a="bout">Per QR weitergeben</button><button class="s" data-a="join">Per QR empfangen</button></div><div id="ml">${msgs()}</div></section>${D.g?'<section><button class="s" data-a="leave">Gruppe auf diesem Handy löschen</button></section>':''}`}
 if(tab==='funk'){const n=P.size;return `<section><h2>Funk</h2><p>${n?[...P.values()].map(o=>esc(o.n)).join(', ')+(n>1?' sind':' ist')+' verbunden.':'Noch niemand verbunden.'}</p>${n?`<button id="ptt"${mic?'':' disabled'}>${mic?'Halten und sprechen':'Kein Mikrofon'}</button><p id="wer" style="text-align:center">Alle hören zu.</p>${[...P.values()].some(o=>o.mute)?'<button class="f" data-a="laut">Ton einschalten</button>':''}`:''}<div class="r" style="margin-top:12px"><button class="${n?'':'p'}" data-a="invite">Handy verbinden</button><button data-a="join">Beitreten</button></div></section>
  <section><h2>So klappt es</h2><ul><li>Alle Handys ins <b>selbe WLAN</b> bringen. Internet ist nicht nötig.</li><li>Kein Strom für den Router: Ein Android-Handy macht einen Hotspot auf, oder ein kleiner Reiserouter läuft an einer Powerbank.</li><li>Einmal pro neuem Handy die beiden Codes scannen. Mit allen anderen in der Gruppe verbindet es sich dann von selbst.</li><li>Reichweite wie euer WLAN, also Wohnung oder Hausflur.</li><li>Diese Seite offen und den Bildschirm an lassen.</li></ul></section>`}
 return `<section><h2>Licht und Ton</h2><div class="r"><button data-a="lamp">Bildschirm-Licht</button><button data-a="sos">SOS blinken</button><button data-a="tone">${ac?'Pfeifton aus':'Pfeifton'}</button><button data-a="geo">Standort</button></div><p class="m">Alpines Notsignal: 6-mal pro Minute rufen, pfeifen oder leuchten, eine Minute Pause, wiederholen.</p></section>
 <section><h2>An andere weitergeben</h2><div class="w"><button class="p" data-a="addr">Mit Internet: QR-Code</button><button data-a="file">Ohne Internet: Datei schicken</button></div><p class="m">iPhones müssen den Notfallmodus einrichten, solange es Internet gibt. Die Datei zeigt auf iPhones nur Notrufe und Anleitungen, Funk geht damit nicht.</p></section>
 <section><h2>Bereit ohne Internet?</h2><p>${FILEMODE?'Du nutzt die weitergegebene Datei. '+(CAN.sec&&CAN.rtc&&CAN.mic?'Funk und Gruppe sind möglich.':'Dein Browser erlaubt hier nur die Anleitungen.'):ready===null?'Wird geprüft …':ready?'Ja, der Notfallmodus ist auf diesem Gerät gespeichert.':'Noch nicht. Mit Internet öffnen, zum Home-Bildschirm hinzufügen und von dort noch einmal starten.'}</p></section>`}
function draw(){const a=document.activeElement;if(a?.id==='mx'){$('#ml').innerHTML=msgs();return}if(talk&&tab==='funk')return;$('#m').innerHTML=V();document.querySelectorAll('#n button').forEach(b=>b.classList.toggle('on',b.dataset.t===tab));$('#st').textContent=P.size?P.size+' verbunden · Notruf 112':'Notruf 112 · Polizei 110'}
function sms(x){const n=(D.plan?.ppl||[]).filter(p=>p.tel);ov(`<h2>Gemerkt</h2><p>${esc(x)}</p><p class="m">${P.size?'An verbundene Handys geschickt.':'Es ist gerade kein Handy verbunden. Schick es am besten auch als SMS:'}</p><div class="w">${n.map(p=>`<a class="b" href="sms:${tel(p.tel)}${/iphone|ipad/i.test(navigator.userAgent)?'&':'?'}body=${encodeURIComponent(x)}">SMS an ${esc(p.n)}</a>`).join('')||`<a class="b" href="sms:${/iphone|ipad/i.test(navigator.userAgent)?'&':'?'}body=${encodeURIComponent(x)}">SMS schreiben</a>`}</div>`)}
const A={ok(){status('Ich bin okay');D.g&&sms('Ich bin okay. '+D.me.n)},hilfe(){status('Ich brauche Hilfe');D.g&&sms('Ich brauche Hilfe! '+D.me.n)},weg(){status('Ich bin unterwegs');D.g&&sms('Ich bin unterwegs. '+D.me.n)},geo(){geo(x=>{post('Mein Standort: '+x);D.g&&sms('Mein Standort: '+x)})},
 aufnehmen:inviteOnly,invite,inv2:invite2,join,bout:bundleOut,zu,addr:addrQR,file:shareFile,lamp(){lamp(false)},sos(){lamp(true)},tone,
 ortpos:ortPos,kmap(b){mapPick(b.dataset.i)},async ortcopy(b){try{await navigator.clipboard.writeText(b.dataset.g);say('Kopiert. In die Suche der Karten-App einfügen.')}catch{say(b.dataset.g)}},
 laut(){for(const o of P.values()){o.a?.play().then(()=>{o.mute=false;draw()}).catch(()=>{})}},
 tel(){const t=prompt('Deine Telefonnummer für die Gruppe:',D.ppl[D.me.id]?.tel||'');if(t!==null){touch({tel:S1(t,30)});draw()}},
 leave(){if(confirm('Gruppe und Nachrichten auf diesem Handy löschen?')){[...P.values()].forEach(gone);D.g=null;D.msgs={};D.ppl={};GKs='';keep();draw()}},
 async rawcopy(){try{await navigator.clipboard.writeText($('#raw').value);say('Kopiert.')}catch{$('#raw').select()}},rawgo(){const s=$('#raw').value.trim();if(s&&onRaw){camOff();onRaw(s)}}};
document.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;if(b.id==='lamp'){clearTimeout(lT);b.classList.add('h');return}
 if(b.id==='end'){if(FILEMODE)return say('Zum Beenden einfach schließen.');D.on=0;keep();if(read('nfhome'))location.href='./?haushalt';else say('Notfallmodus aus. Du kannst die App jetzt schließen.');return}
 if(b.dataset.t){tab=b.dataset.t;draw();scrollTo(0,0);return}if(b.dataset.a)A[b.dataset.a]?.(b)});
document.addEventListener('submit',e=>{e.preventDefault();if(e.target.id==='mf'){const x=$('#mx'),v=x.value.trim();if(!v)return;x.value='';x.blur();post(v)}});
const hold=on=>e=>{if(e.target.closest?.('#ptt')){e.preventDefault();speak(on)}else if(!on&&talk)speak(false)};
document.addEventListener('pointerdown',hold(true));['pointerup','pointercancel'].forEach(x=>document.addEventListener(x,hold(false)));document.addEventListener('contextmenu',e=>{if(e.target.closest?.('#ptt'))e.preventDefault()});
document.addEventListener('keydown',e=>{if((e.key===' '||e.key==='Enter')&&e.target.id==='ptt'){e.preventDefault();speak(true)}if(e.key==='Escape'&&!$('#ov').classList.contains('h'))zu()});document.addEventListener('keyup',e=>{if(e.target.id==='ptt')speak(false)});
document.addEventListener('visibilitychange',async()=>{if(document.hidden)speak(false);else if(P.size)try{lock=await navigator.wakeLock?.request('screen')}catch{}});
$('#n').classList.remove('h');draw();
if('serviceWorker' in navigator&&location.protocol==='https:')navigator.serviceWorker.register('sw.js').then(()=>navigator.serviceWorker.ready).then(()=>setTimeout(async()=>{ready=await check();if(tab==='tools')draw()},1500)).catch(()=>{ready=false});else ready=false;
navigator.storage?.persist?.().catch(()=>{});
}
