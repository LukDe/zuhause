/* Zuhause – Rechenkern: reine Funktionen ohne Oberfläche, Speicher und Netz.
   Wird vor app.js geladen und in tests/ einzeln geprüft. Hier nichts einbauen, was die Seite oder Daten verändert. */
/* ---- Zahlen und Tage ---- */
const pad=n=>String(n).padStart(2,'0');
const ymd=d=>d.getFullYear()+'-'+pad(d.getMonth()+1)+'-'+pad(d.getDate());
const pd=s=>{const[y,m,d]=String(s||'').split('-').map(Number);return y?new Date(y,(m||1)-1,d||1):new Date(NaN)};
const ft=d=>d.toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'});
const num=v=>{if(typeof v==='number')return v;const s=String(v??'').trim();const n=s.includes(',')?parseFloat(s.replace(/\./g,'').replace(',','.')):parseFloat(s);return isNaN(n)?0:n};

/* ---- Abgleich zwischen Geräten (Drei-Wege) ---- */
const GRP={expenses:[['amount','shares','split','paidBy','cats','kw','settle','acc']],events:[['d1','t1','d2','t2','allday']],shopping:[['done','logged']],chores:[['last','lastBy','due','log','doneN']],contracts:[['cost','interval','first','share','shares']],fam:[['res','st']],todos:[['done','doneBy','doneAt']]};
const isO=x=>!!x&&typeof x==='object'&&!Array.isArray(x),jq=(a,b)=>a===b||JSON.stringify(a)===JSON.stringify(b);
function mgV(b,l,r,late){if(jq(l,r))return r;if(jq(l,b))return r;if(jq(r,b))return l;if(isO(l)&&isO(r))return mgO(isO(b)?b:{},l,r,late);
 if(Array.isArray(l)&&Array.isArray(r)){const B=Array.isArray(b)?b:[],id=x=>isO(x)&&x.id!=null;if([...l,...r,...B].every(id)){const M=L=>new Map(L.map(x=>[x.id,x])),mb=M(B),ml=M(l),mr=M(r),o=[],A=late?l:r,Z=late?r:l;for(const x of[...A,...Z.filter(y=>!(late?ml:mr).has(y.id))]){const L=ml.get(x.id),R=mr.get(x.id),b0=mb.get(x.id);if(L&&R)o.push(mgV(b0,L,R,late));else if(!b0||!jq(L||R,b0))o.push(L||R)}return o}
  if([...l,...r,...B].every(x=>typeof x==='string')){const s=new Set(r),bs=new Set(B),ls=new Set(l);for(const x of l)if(!bs.has(x))s.add(x);for(const x of B)if(!ls.has(x))s.delete(x);return[...s]}}
 return late?l:r}
function mgO(b,l,r,late,G=[]){const o={},K=new Set([...Object.keys(r),...Object.keys(l)]),done=new Set();for(const g of G){const ch=x=>g.some(k=>!jq(x[k],b[k])),w=ch(l)&&ch(r)?(late?l:r):ch(l)?l:r;for(const k of g){done.add(k);if(k in w)o[k]=w[k]}}for(const k of K){if(done.has(k))continue;const v=mgV(b[k],l[k],r[k],late);if(v!==undefined)o[k]=v}return o}
function merge3(c,loc,rem,base){const o={},C=c.replace('priv:','');loc=loc||{};for(const id of new Set([...Object.keys(rem),...Object.keys(loc)])){const l=loc[id],r=rem[id],b=base[id];
  if(!l){o[id]=r;continue}if(!r){if(b&&jq(l,b))continue;o[id]=l;continue}
  if(jq(l,r)||(b&&jq(l,b))){o[id]=r;continue}if(b&&jq(r,b)){o[id]=l;continue}
  const late=(l._u||0)>(r._u||0);if(l._del||r._del){const sw=l._sw?l:r._sw?r:null,k=sw===l?r:l;o[id]=sw&&!k._del?(!k.done&&(b&&!b._del?b.done:num(k._u)>num(sw._u))?k:sw):late?l:r;continue} // _sw: automatisch aufgeräumt; nur ein bewusst zurückgenommenes Häkchen holt den Eintrag zurück
  const m=mgO(b&&!b._del?b:{},l,r,late,GRP[C]);m._u=Math.max(l._u||0,r._u||0)+1;m._by=(late?l:r)._by;if(m._by===undefined)delete m._by;o[id]=m}return o}

/* ---- Import: Kontoauszüge, Splitwise, Goodbudget, Kalender ---- */
const fnv=s=>{let h=2166136261;for(let i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619)}return(h>>>0).toString(36)};
async function readText(file){const b=new Uint8Array(await file.arrayBuffer());if(b[0]===0xFF&&b[1]===0xFE)return new TextDecoder('utf-16le').decode(b).replace(/^\uFEFF/,'');if(b[0]===0xFE&&b[1]===0xFF)return new TextDecoder('utf-16be').decode(b).replace(/^\uFEFF/,'');try{return new TextDecoder('utf-8',{fatal:true}).decode(b).replace(/^\uFEFF/,'')}catch{return new TextDecoder('windows-1252').decode(b)}}
function csvParse(text){const first=text.split(/\r?\n/).slice(0,15).join('\n'),cnt=c=>(first.match(new RegExp('\\'+c,'g'))||[]).length,del=[';',',','\t'].sort((a,b)=>cnt(b)-cnt(a))[0];
 const rows=[];let row=[],f='',q=false;for(let i=0;i<text.length;i++){const c=text[i];if(q){if(c==='"'){if(text[i+1]==='"'){f+='"';i++}else q=false}else f+=c}else if(c==='"')q=true;else if(c===del){row.push(f);f=''}else if(c==='\n'||c==='\r'){if(c==='\r'&&text[i+1]==='\n')i++;row.push(f);rows.push(row);row=[];f=''}else f+=c}
 if(f||row.length){row.push(f);rows.push(row)}return rows.map(r=>r.map(x=>x.trim())).filter(r=>r.some(x=>x))}
function numDE(s){s=String(s||'').replace(/[€\s]|EUR/gi,'');if(!s)return NaN;const neg=/^-|-$|^\(.*\)$/.test(s);s=s.replace(/[-+()]/g,'');const lc=s.lastIndexOf(','),ld=s.lastIndexOf('.');
 if(lc>-1&&ld>-1)s=lc>ld?s.replace(/\./g,'').replace(',','.'):s.replace(/,/g,'');else if(lc>-1)s=s.replace(/\./g,'').replace(',','.');else if(ld>-1&&/\.\d{3}$/.test(s)&&(s.match(/\./g)||[]).length>=1&&!/\.\d{1,2}$/.test(s))s=s.replace(/\./g,'');
 const n=parseFloat(s);return isNaN(n)?NaN:(neg?-n:n)}
function dateAny(s){s=String(s||'').trim();let m=s.match(/^(\d{4})-(\d{2})-(\d{2})/);if(m)return m[1]+'-'+m[2]+'-'+m[3];m=s.match(/^(\d{1,2})\.(\d{1,2})\.(\d{2,4})/);if(m){let y=+m[3];if(y<100)y+=2000;return y+'-'+pad(m[2])+'-'+pad(m[1])}
 m=s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{2,4})/);if(m){let y=+m[3];if(y<100)y+=2000;return y+'-'+pad(m[1])+'-'+pad(m[2])}return ''}
function detectImport(name,text){const low=name.toLowerCase();
 if(/\.ics$/.test(low)||/BEGIN:VCALENDAR/.test(text))return{kind:'ics',events:icsParse(text)};
 if(/^\s*\{/.test(text)){try{const j=JSON.parse(text);if(j.type==='zuhause-paket')return{kind:'paket',data:j};if(j.type==='zuhause-verschluesselt')return{kind:'enc',data:j}}catch{}}
 if(/<Document[\s>][\s\S]*camt\.05[234]/i.test(text)||/<BkToCstmrStmt>/.test(text)){const tx=camtParse(text);return{kind:'bank',fmt:'CAMT',tx,acct:tx.acct,bal:tx.bal}}
 const rows=csvParse(text);if(!rows.length)return null;const H=rows[0].map(h=>h.toLowerCase());
 // Splitwise: Kopfzeile in jeder App-Sprache, auch wenn Titelzeilen davor stehen
 {const isCur=h=>/^(currency|währung|waehrung|moneda|valuta|devise|moeda)$/.test(h),isCost=h=>/^(cost|kosten|betrag|preis|importe|costo|coût|cout|custo)$/.test(h),isDate=h=>/^(date|datum|fecha|data)$/.test(h);
  const hi=rows.slice(0,10).findIndex(r=>{const l=r.map(x=>x.trim().toLowerCase());return l.some(isDate)&&l.some(isCost)&&l.some(isCur)&&l.length>=5});
  if(hi>-1){const l=rows[hi].map(x=>x.trim().toLowerCase()),ci=l.findIndex(isCur),R=rows.slice(hi);R[0]=R[0].map(x=>x.trim());return{kind:'splitwise',rows:R,persons:R[0].slice(ci+1).filter(Boolean)}}}
 if(H.includes('envelope')&&H.includes('amount')&&H.includes('name'))return{kind:'goodbudget',rows};
 const tx=bankCsv(rows);return tx&&tx.length?{kind:'bank',fmt:'CSV',tx,acct:tx.acct,bal:tx.bal}:null}
function bankCsv(rows){let hi=rows.findIndex(r=>{const l=r.map(x=>x.toLowerCase());return l.some(x=>/buchung|datum|date|valuta/.test(x))&&l.some(x=>/betrag|umsatz|amount|soll|haben/.test(x))});if(hi<0)return null;
 const H=rows[hi].map(x=>x.toLowerCase().replace(/[^a-zäöüß/ ()]/g,'').trim()),f=(re,not)=>H.findIndex(h=>re.test(h)&&!(not&&not.test(h)));
 const di=[f(/^buchungstag|^buchungsdatum|^buchung$/),f(/^datum|^date|booking/),f(/valuta|wertstellung/)].find(i=>i>-1),ai=f(/betrag|umsatz|amount/,/saldo|ursprung|fremd/),si=f(/^soll$/),hb=f(/^haben$/),sh=f(/^s ?\/ ?h$|soll ?\/ ?haben|^sh$/),
  ni=f(/begünstigt|beguenstigt|zahlungsbeteiligt|zahlungsempf|empfänger|empfaenger|auftraggeber|zahlungspflichtig|gegenpartei|counterparty|payee|sender|recipient|absender|^name/),pi=f(/verwendungszweck|beschreibung|description|reference|zweck/),ti=f(/buchungstext|vorgang|umsatzart|transaktionstyp|bookingtype|transactiontype|^type$/),ui=f(/accounttype|unterkonto|^space|^pocket|kontoart/),ci=f(/^kategorie|^category|^categorie/);
 if(di<0||(ai<0&&si<0))return null;const out=[],bi=f(/saldo|kontostand/),oi=f(/auftragskonto|^konto$|eigene iban|kontonummer des kontos/);let bal=null,acct='';
 for(const r of rows.slice(0,hi)){const l=r.join(' ');if(!acct){const m=l.match(/\b([A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?)\b/);if(m)acct=m[1].replace(/ /g,'')}if(/kontostand|saldo/i.test(l)){const nums=r.map(numDE).filter(x=>!isNaN(x)),d=r.map(dateAny).find(Boolean)||(l.match(/\d{1,2}\.\d{1,2}\.\d{2,4}/)||[])[0];if(nums.length)bal={amount:nums[nums.length-1],date:d?dateAny(d)||d:''}}}
 for(const r of rows.slice(hi+1)){const date=dateAny(r[di]);if(!date)continue;let a=ai>-1?numDE(r[ai]):(numDE(r[hb])||0)-(numDE(r[si])||0);if(isNaN(a))continue;if(sh>-1&&/^s/i.test(r[sh]||''))a=-Math.abs(a);if(!acct&&oi>-1&&r[oi])acct=r[oi].replace(/ /g,'');
  const sal=bi>-1?numDE(r[bi]):NaN;if(!isNaN(sal)&&(!bal||!bal.fromRow||date>bal.date))bal={amount:sal,date,fromRow:1};
  out.push({date,amount:Math.round(a*100)/100,name:(ni>-1?r[ni]:'')||'',memo:[pi>-1?r[pi]:'',ti>-1?r[ti]:''].filter(Boolean).join(' · '),sub:ui>-1?(r[ui]||'').trim():'',bcat:ci>-1?(r[ci]||'').trim():''})}
 out.acct=acct;out.bal=bal;return out}
function camtParse(xml){const doc=new DOMParser().parseFromString(xml,'application/xml'),q=(el,path)=>{let e=el;for(const p of path.split('/')){e=e&&[...e.children].find(c=>c.localName===p);if(!e)return ''}return e.textContent.trim()};
 const st=doc.getElementsByTagNameNS('*','Stmt')[0]||doc.getElementsByTagNameNS('*','Rpt')[0],acct=st?q(st,'Acct/Id/IBAN'):'';let bal=null;
 for(const b of doc.getElementsByTagNameNS('*','Bal')){if(['CLBD','CLAV','ITBD'].includes(q(b,'Tp/CdOrPrtry/Cd'))&&!bal){const a=parseFloat(q(b,'Amt'));if(!isNaN(a))bal={amount:(q(b,'CdtDbtInd')==='DBIT'?-1:1)*a,date:dateAny(q(b,'Dt/Dt')||q(b,'Dt/DtTm'))}}}
 const L=[...doc.getElementsByTagNameNS('*','Ntry')].map(n=>{const a=numDE(q(n,'Amt').replace('.',','))||parseFloat(q(n,'Amt')),cd=q(n,'CdtDbtInd'),tx=[...n.getElementsByTagNameNS('*','TxDtls')][0]||n;
  const nm=cd==='DBIT'?(q(tx,'RltdPties/Cdtr/Nm')||q(tx,'RltdPties/Cdtr/Pty/Nm')):(q(tx,'RltdPties/Dbtr/Nm')||q(tx,'RltdPties/Dbtr/Pty/Nm'));
  return{date:dateAny(q(n,'BookgDt/Dt')||q(n,'BookgDt/DtTm')||q(n,'ValDt/Dt')),amount:Math.round((cd==='DBIT'?-1:1)*Math.abs(parseFloat(q(n,'Amt'))||a)*100)/100,name:nm,memo:[...tx.getElementsByTagNameNS('*','Ustrd')].map(x=>x.textContent.trim()).join(' ')||q(n,'AddtlNtryInf')}}).filter(t=>t.date&&!isNaN(t.amount));L.acct=acct;L.bal=bal;return L}
function icsParse(t){const L=t.replace(/\r?\n[ \t]/g,'').split(/\r?\n/),out=[];let ev=null;
 const dt=v=>{const m=String(v).match(/(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2}))?(Z)?/);if(!m)return null;if(m[6]){const d=new Date(Date.UTC(+m[1],m[2]-1,+m[3],+m[4],+m[5]));return{d:ymd(d),t:ft(d),all:false}}return{d:m[1]+'-'+m[2]+'-'+m[3],t:m[4]?m[4]+':'+m[5]:'',all:!m[4]}};
 const un=s=>s.replace(/\\n/gi,'\n').replace(/\\([,;\\])/g,'$1');
 for(const l of L){if(l==='BEGIN:VEVENT')ev={};else if(l==='END:VEVENT'){if(ev&&ev.s)out.push(ev);ev=null}else if(ev){const i=l.indexOf(':'),k=l.slice(0,i).split(';')[0].toUpperCase(),v=l.slice(i+1);
  if(k==='DTSTART')ev.s=dt(v);else if(k==='DTEND')ev.e=dt(v);else if(k==='SUMMARY')ev.title=un(v);else if(k==='DESCRIPTION')ev.note=un(v);else if(k==='LOCATION')ev.loc=un(v);else if(k==='UID')ev.uid=v;else if(k==='RRULE')ev.rr=true}}
 return out}

/* ---- Belege: aus erkanntem Text werden Geschäft, Betrag, Datum, Positionen ---- */
const SHOPS=[
 {k:'food',re:/\b(rewe|edeka|e center|aldi|lidl|netto|penny|kaufland|denn'?s|alnatura|bio ?company|basic|globus|norma|tegut|marktkauf|nahkauf|hofladen|wochenmarkt|bioladen|reformhaus)\b/i},
 {k:'drug',re:/\b(dm[- ]?drogerie|dm|rossmann|m[üu]ller drogerie|budni)\b/i},
 {k:'pets',re:/\b(fressnapf|futterhaus|zooplus|tierarzt|tierklinik|tierärzt\w*)\b/i},
 {k:'fuel',re:/\b(aral|shell|esso|jet|totalenergies|agip|eni|avia|hem|orlen|tankstelle|super e10|diesel)\b/i},
 {k:'home',re:/\b(ikea|obi|bauhaus|hornbach|toom|hagebau|poco|xxxlutz|höffner|tedi|action)\b/i},
 {k:'health',re:/\b(apotheke|sanitätshaus|optiker|fielmann)\b/i},
 {k:'eat',re:/\b(restaurant|ristorante|pizzeria|bistro|caf[eé]|bäckerei|backhaus|imbiss|döner|sushi|trattoria|gaststätte)\b/i},
 {k:'move',re:/\b(bvg|deutsche bahn|db fernverkehr|s-bahn|mvg|hvv|flixbus|taxi)\b/i}];
const mKey=s=>String(s||'').toLowerCase().replace(/[^a-zäöüß0-9]+/g,' ').trim().split(' ').slice(0,2).join(' ');
function parseReceipt(text){
 const lines=text.split('\n').map(l=>l.replace(/[|_]+/g,' ').replace(/\s+/g,' ').trim()).filter(l=>l.length>1);
 const amts=l=>[...l.matchAll(/(-?\d{1,4}(?:[. ]\d{3})*[,.] ?\d{2})(?![\d%])/g)].map(m=>parseFloat(m[1].replace(/ /g,'').replace(/[.](?=\d{3}[,.])/g,'').replace(',','.'))).filter(x=>!isNaN(x));
 const NOT=/mwst|ust|netto|steuer|rückgeld|zurück|gegeben|rabatt|pfand ?rück|bonus|punkte|payback/i;let total=null,sure=true;
 for(const re of [/zu zahlen|endbetrag|gesamtbetrag|zahlbetrag/i,/\b(summe|gesamt|total)\b/i,/(girocard|ec[- ]?karte|kartenzahlung|bar(zahlung)?\b|visa|mastercard|maestro|apple pay|google pay)/i]){
  for(const l of lines){if(re.test(l)&&!NOT.test(l)){const a=amts(l).filter(x=>x>0);if(a.length){total=a[a.length-1];break}}}if(total!=null)break}
 if(total==null){const a=lines.filter(l=>!NOT.test(l)).flatMap(amts).filter(x=>x>0&&x<5000);if(a.length){total=Math.max(...a);sure=false}}
 let date=null;for(const l of lines){const m=l.match(/\b(\d{1,2})[.\/-](\d{1,2})[.\/-](\d{2,4})\b/);if(m){let y=+m[3];if(y<100)y+=2000;if(+m[2]>=1&&+m[2]<=12&&+m[1]>=1&&+m[1]<=31&&y>2015&&y<2100){date=y+'-'+pad(m[2])+'-'+pad(m[1]);break}}}
 const shop=SHOPS.find(s=>s.re.test(text)),sm=shop?text.match(shop.re)[0]:'';
 let merchant=sm?sm.replace(/(^|\s)\S/g,c=>c.toUpperCase()):'';
 if(!merchant)for(const l of lines.slice(0,6)){const letters=(l.match(/[a-zäöüß]/gi)||[]).length;if(letters>=3&&letters/l.length>.6&&!/kassenbon|beleg|rechnung|quittung|www|tel|str\.|straße|filiale|willkommen|^\d/i.test(l)){merchant=l.slice(0,40);break}}
 const vat={};for(const l of lines){if(/mwst|ust|steuer|netto|%/i.test(l)){const p=l.match(/\b(7|19)\s?[,.]?\s?0{0,2}\s?%/);if(p){const a=amts(l).filter(x=>x>0);if(a.length)vat[p[1]]=Math.round(Math.min(...a)*100)/100}}}
 const items=[],stop=lines.findIndex(l=>/\b(summe|gesamt|zu zahlen|total)\b/i.test(l));
 for(const l of lines.slice(0,stop>0?stop:lines.length)){const m=l.match(/^(.{3,}?)\s+(-?\d{1,4}[,.]\d{2})\s*[A-Z12*]?\s*$/);if(m&&!NOT.test(l)&&/[a-zäöü]{2}/i.test(m[1]))items.push({t:m[1].replace(/\s*\d+\s*[xX*]\s*$/,'').slice(0,40),p:parseFloat(m[2].replace(',','.'))})}
 return{merchant,kind:shop?.k||'',total,sure,date,vat,items:items.slice(0,40)}}

/* ---- Energie: Anteil am Jahresverbrauch ---- */
const GTZ=[170,150,130,80,40,40/92*30,40/92*31,40/92*31,30,80,120,160],ENA={strom:['⚡ Strom','kWh'],gas:['🔥 Gas','m³'],waerme:['♨️ Fernwärme','kWh'],heizstrom:['🌡 Wärmepumpe oder Heizstrom','kWh'],wasser:['💧 Wasser','m³']},enHeat=z=>['gas','waerme','heizstrom'].includes(z.art),enUnit=z=>ENA[z.art]?.[1]||'';
const enDays=(a,b)=>Math.round((pd(b)-pd(a))/864e5);
// Strom: Jahresgang nach der Dynamisierung des BDEW-Standardlastprofils H0, im Winter mehr, im Sommer weniger
const H0F=t=>-3.92e-10*t**4+3.2e-7*t**3-7.02e-5*t*t+2.1e-3*t+1.24,H0S=[...Array(365)].reduce((s,_,i)=>s+H0F(i+1),0)/365,enH0=x=>H0F(Math.min(365,Math.round((Date.UTC(x.getFullYear(),x.getMonth(),x.getDate())-Date.UTC(x.getFullYear(),0,1))/864e5)+1))/H0S;
// Anteil am Jahresverbrauch zwischen zwei Tagen (a zählt mit, b nicht)
function enW(z,a,b){if(!(a<b))return 0;const h=enHeat(z),ww=h&&z.ww?.2:0;if(z.art==='strom'){let s=0,x=pd(a);for(let n=enDays(a,b);n>0;n--){s+=enH0(x);x.setDate(x.getDate()+1)}return s/365}if(!h)return enDays(a,b)/365;let s=0,x=pd(a);const e=pd(b);while(x<e){const y=x.getFullYear(),m=x.getMonth(),n=new Date(y,m+1,1),t=n<e?n:e,dm=new Date(y,m+1,0).getDate(),k=Math.round((t-x)/864e5);s+=k*(GTZ[m]/1000/dm*(1-ww)+ww/365);x=t}return s}
const KERN=1;
