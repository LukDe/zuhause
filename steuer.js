/* Zuhause – Rechenkern für die private Einkommensteuer. Rechnet nur im Browser, speichert und sendet nichts.
   Schätzung ohne Gewähr: keine Günstigerprüfung für Kinder, Riester und Kapitalerträge. */
const ST=(()=>{
const num=v=>{const n=typeof v==='number'?v:parseFloat(String(v??'').replace(/\s/g,'').replace(',','.'));return Number.isFinite(n)?n:0},r2=n=>Math.round((n+Number.EPSILON*Math.sign(n))*100)/100;
/* Werte je Jahr: Tarif nach § 32a EStG, Freigrenze Soli, Höchstbetrag Altersvorsorge, Pauschalen */
const J={
2025:{t:[12096,17443,68480,277825,932.30,176.64,1015.13,10911.92,19246.67],soli:19950,av:29344,km:[.30,.38],anp:1230,gew:0,partei:825},
2026:{t:[12348,17799,69878,277825,914.51,173.10,1034.87,11135.63,19470.38],soli:20350,av:30826,km:[.38,.38],anp:1230,gew:1,partei:1650}};
const jahr=y=>J[y]||J[Math.max(2025,Math.min(2026,+y||2026))],fest=y=>!!J[y];
const roh=(x,T)=>{const[a,b,c,d,p,q,s,m,n]=T;x=Math.floor(Math.max(0,x)+1e-6);if(x<=a)return 0;if(x<=b){const y=(x-a)/1e4;return(p*y+1400)*y}if(x<=c){const z=(x-b)/1e4;return(q*z+2397)*z+s}return x<=d?.42*x-m:.45*x-n};
const tarif=(x,y,zus)=>{const T=jahr(y).t;return zus?2*Math.floor(roh(Math.floor(Math.max(0,x))/2,T)+1e-6):Math.floor(roh(x,T)+1e-6)};
/* Progressionsvorbehalt: Lohnersatz bleibt steuerfrei, erhöht aber den Satz */
const mitSatz=(z,le,y,zus)=>{z=Math.floor(Math.max(0,z));if(!(le>0)||!z)return tarif(z,y,zus);const s=Math.floor(tarif(z+le,y,zus)/(z+Math.floor(le))*1e6)/1e6;return Math.floor(z*s+1e-6)};
const zumutbar=(g,zus,ki)=>{g=Math.max(0,g);const p=ki>=3?[1,1,2]:ki>0?[2,3,4]:zus?[4,5,6]:[5,6,7],a=Math.min(g,15340),b=Math.max(0,Math.min(g,51130)-15340),c=Math.max(0,g-51130);return r2((a*p[0]+b*p[1]+c*p[2])/100)};
const fahrt=(km,tage,y,auto)=>{km=Math.floor(num(km));const[a,b]=jahr(y).km,v=r2(num(tage)*(Math.min(km,20)*a+Math.max(0,km-20)*b));return auto?v:Math.min(4500,v)};
/* o: y,zus,ki,kr | br,ls,so,ks,rvn,rvg,kv,pv,av,kg,le | br2,ls2,so2,ks2,rvn2,rvg2,kvp2 | wk{fahrt,ho,sonst},gew | sonst,F[{g,art,mess,gst}] | sp,partei,kist,kiB,basis,vers | krank | hw,dl,mini | vz */
function calc(o){const P=jahr(o.y),zus=!!o.zus,f=zus?2:1,n=k=>num(o[k]),F=o.F||[];
 const ho=Math.min(210,num(o.ho))*6,wkE=r2(num(o.fahrt)+ho+n('wk')),wkP=P.anp,gew=P.gew?n('gew'):0,wkS=r2(wkE+(P.gew?0:n('gew')));
 const wk=n('br')>0?Math.min(Math.max(wkP,wkS)+gew,Math.max(n('br'),wkS+gew)):0,wk2=zus&&n('br2')>0?Math.min(wkP,n('br2')):0;
 const eN=r2(n('br')-wk+(zus?n('br2')-wk2:0)),eF=r2(F.reduce((s,x)=>s+num(x.g),0)),eS=n('sonst'),gde=r2(eN+eF+eS);
 const rv=r2(n('rvn')+n('basis')+(zus?n('rvn2'):0)),ag=r2(n('rvg')+(zus?n('rvg2'):0)),alt=Math.max(0,r2(Math.min(rv+ag,P.av*f)-ag));
 const kvB=r2(n('kv')*(o.kg?.96:1)+n('pv')+(zus?n('kvp2')*.96:0)),rest=r2(n('kv')*(o.kg?.04:0)+n('av')+n('vers')+(zus?n('kvp2')*.04:0)),H=(n('br')>0?1900:2800)+(zus?(n('br2')>0?1900:2800):0),sv=Math.max(kvB,Math.min(r2(kvB+rest),H));
 const pMax=P.partei*2*f,pA=Math.min(n('partei'),pMax),pR=Math.min(n('partei')-pA,pMax),sp=Math.min(r2(n('sp')+pR),r2(Math.max(0,gde)*.2)),kib=Math.min(r2(n('kiB')*.8),4800*Math.max(1,n('ki'))),kist=r2(n('ks')+(zus?n('ks2'):0)+n('kist')),so=r2(sp+kib+kist),sa=Math.max(36*f,so);
 const zb=zumutbar(gde,zus,n('ki')),agb=Math.max(0,r2(n('krank')-zb));
 const zve=Math.max(0,Math.floor(r2(gde-alt-sv-sa-agb))),t=mitSatz(zve,n('le'),o.y,zus);
 const G=F.filter(x=>x.art==='G'),pos=Math.max(0,eN)+F.reduce((s,x)=>s+Math.max(0,num(x.g)),0)+Math.max(0,eS),gG=G.reduce((s,x)=>s+Math.max(0,num(x.g)),0),e35=Math.min(G.reduce((s,x)=>s+Math.min(num(x.mess)*4,num(x.gst)),0),pos?t*gG/pos:0);
 const e34=pA*.5,e35a=Math.min(n('hw')*.2,1200)+Math.min(n('dl')*.2,4000)+Math.min(n('mini')*.2,510),est=r2(Math.max(0,t-e35-e34-e35a)),est0=r2(Math.max(0,t-e34-e35a));
 const fg=P.soli*f,soli=est>fg?Math.floor(Math.min(est*.055,(est-fg)*.119)*100)/100:0,ki=Math.floor(est0*num(o.kr))/100,soll=r2(est+soli+ki),ist=r2(n('ls')+n('so')+n('ks')+(zus?n('ls2')+n('so2')+n('ks2'):0)+n('vz'));
 return{wkE:wkS,wkP,wk:r2(wk),gew,eN,eF,eS,gde,alt,sv,svB:kvB,svFrei:r2(Math.max(0,H-kvB)),sa,sp,kib,kist,zb,agb,zve,t,e35:r2(e35),e34:r2(e34),e35a:r2(e35a),est,soli,ki,soll,ist,erg:r2(ist-soll),grenz:r2((tarif(zve,o.y,zus)-tarif(zve-1000,o.y,zus))/1000*100)}}
/* Fristen: fällt der letzte Tag auf ein Wochenende, gilt der nächste Werktag */
const werktag=(y,m,d)=>{const x=new Date(Date.UTC(y,m-1,d));while([0,6].includes(x.getUTCDay())||(x.getUTCMonth()===0&&x.getUTCDate()===1))x.setUTCDate(x.getUTCDate()+1);return x.toISOString().slice(0,10)};
const frist=(y,pflicht)=>pflicht?werktag(y+1,7,31):werktag(y+4,12,31);
/* Kategorien: Bezeichnung, Formular in Mein ELSTER, Hinweis */
const KAT={
 arbm:['Arbeitsmittel','Anlage N','Zählt nur der Anteil, den du beruflich nutzt.'],fort:['Fortbildung','Anlage N','Zählt, wenn es deinem Beruf dient und niemand es erstattet hat.'],tel:['Telefon und Internet','Anlage N','Ohne Nachweis gelten 20 %, höchstens 20 € im Monat, wenn du beruflich telefonierst oder online bist.'],reise:['Dienstreisen und berufliche Fahrten','Anlage N','Nur, was dein Arbeitgeber nicht erstattet hat.'],wk:['Andere Berufskosten','Anlage N','Zum Beispiel Bewerbungen, Berufsverband, Hilfe bei der Anlage N.'],gew:['Gewerkschaft','Anlage N','Zählt ab 2026 zusätzlich zum Pauschbetrag.'],
 spende:['Spenden','Anlage Sonderausgaben','Bis 300 € je Spende reicht der Kontoauszug, darüber brauchst du eine Bescheinigung.'],partei:['Parteien','Anlage Sonderausgaben','Beiträge und Spenden. Die Hälfte kommt direkt zurück.'],kist:['Kirchensteuer, selbst gezahlt','Anlage Sonderausgaben','Nur, was nicht schon vom Gehalt abging.'],kiB:['Kinderbetreuung','Anlage Kind','80 % der Betreuung, ohne Essen. Nur per Überweisung und mit Rechnung.'],
 vers:['Versicherungen','Anlage Vorsorgeaufwand','Haftpflicht, Unfall, Berufsunfähigkeit, Risikoleben, Kranken-Zusatz. Nicht: Hausrat, Rechtsschutz, Kasko.'],basis:['Basisrente (Rürup)','Anlage Vorsorgeaufwand',''],riester:['Riester','Anlage AV','Das Finanzamt prüft selbst, ob es mehr bringt als die Zulage. In der Schätzung nicht enthalten.'],
 krank:['Krankheitskosten','Anlage Außergewöhnliche Belastungen','Mit Rezept oder ärztlicher Verordnung, ohne Erstattung der Kasse.'],
 hw:['Handwerker','Anlage Haushaltsnahe Aufwendungen','Nur Arbeit, Anfahrt und Maschinen, kein Material. Mit Rechnung und Überweisung, nicht bar.'],dl:['Hilfe im Haushalt','Anlage Haushaltsnahe Aufwendungen','Putzen, Garten, Umzug, Tierbetreuung bei dir zu Hause. Mit Rechnung und Überweisung, nicht bar.'],mini:['Minijob im Haushalt','Anlage Haushaltsnahe Aufwendungen','Angemeldet bei der Minijob-Zentrale.'],
 vz:['Vorauszahlungen Einkommensteuer','Schon gezahlt','Nur Zahlungen für dieses Steuerjahr, keine Nachzahlung für frühere Jahre.']};
const RE=[['',/aufrundung|textilreinigung|chemische reinigung|reinigungsmittel|fahrschule|fahrzeugreinigung|sanit(ä|ae)tshaus.*kosmetik/],
 ['vz',/einkommen ?steuer|est[- ]?vorausz|\bfinanzamt\b|\bfinanzkasse\b/],['kist',/kirchensteuer|kirchgeld/],['gew',/gewerkschaft|\bver\.?di\b|\big metall\b|\big bau\b|\big ?bce\b|\bngg\b|marburger bund|\bdbb\b/],
 ['partei',/\bspd\b|\bcdu\b|\bcsu\b|\bfdp\b|\bafd\b|b(ü|ue)ndnis ?90|die gr(ü|ue)nen|die linke\b|\bbsw\b|volt deutschland|freie w(ä|ae)hler|parteibeitrag|parteispende/],['basis',/r(ü|ue)rup|basisrente/],['riester',/riester/],
 ['kiB',/\bkita\b|kindergarten|\bhort\b|tagesmutter|babysit|kinderbetreuung/],['mini',/minijob[- ]?zentrale/],
 ['dl',/putz(hilfe|frau|kraft|dienst)|helpling|(haus|wohnungs|fenster|treppen|geb(ä|ae)ude|teppich)[a-zäöü]*reinigung|fensterputz|gartenpflege|gartenarbeit|umzugs(firma|unternehmen|service)|spedition|hausmeister|winterdienst|(hunde|tier|katzen)(sitter|betreuung|sitting)|gassi|pflegedienst/],
 ['hw',/schornstein|kaminkehrer|malermeister|malerbetrieb|maler(arbeiten)|elektro(meister|installation|betrieb|technik)|elektriker|sanit(ä|ae)r|heizungs(bau|wartung|technik)|klempner|tischlerei|schreinerei|dachdecker|installateur|rohrreinigung|schl(ü|ue)sseldienst|fliesenleger|parkettleger|glaserei|handwerker/],
 ['wk',/steuerberat|lohnsteuerhilfe|taxfix|smartsteuer|wiso steuer|wundertax|berufsverband/],['fort',/fortbildung|weiterbildung|seminar|kongress|fachtagung|udemy|coursera|linkedin learning|fernstudium/],
 ['arbm',/schreibtisch|b(ü|ue)rostuhl|monitor\b|notebook|laptop|macbook|\bdrucker\b|\btoner\b|tastatur|headset|webcam|arbeitskleidung|sicherheitsschuh|fachbuch|fachliteratur/],
 ['vers',/haftpflicht|unfallvers|berufsunf|risikoleben|zahnzusatz|krankenzusatz|zusatzversicherung|kfz.?versicherung|autoversicherung/]];
const rat=(txt,c)=>{const t=String(txt||'').toLowerCase();for(const[k,re]of RE)if(re.test(t))return k;return{donation:'spende',health:'krank',phone:'tel',education:'fort'}[c]||''};
const zaehlt=(k,a)=>k==='tel'?r2(Math.min(20,a*.2)):r2(a);
return{calc,tarif,zumutbar,fahrt,frist,KAT,rat,zaehlt,jahr,fest,num,r2}})();
