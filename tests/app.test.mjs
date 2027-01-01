// Die ganze App im Browser gegen ein nachgestelltes GitHub: einrichten, zweites Handy, offline, Konflikt, Update.
import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import * as pw from 'playwright';
import { GitHub, serve, TOKEN, REPO } from './github.mjs';
const ROOT = new URL('../', import.meta.url).pathname.replace(/\/$/, ''), PW = 'ein-langes-testpasswort';
const HOOK = ';window.__t={S,wa:waRun,put,del,save,sync,pend:pendingCount,data:()=>DATA,view:()=>view,err:()=>syncErr,priv:()=>!!PKEY,upload,raw:async id=>[...await dec(await blob(FILES["f/"+id+".bin"]),"files/"+id)]};\n}';
let srv, br, gh; const errors = [];
before(async () => { srv = await serve(ROOT); br = await pw[process.env.BROWSER || 'chromium'].launch(process.env.CHROMIUM ? { executablePath: process.env.CHROMIUM } : {}); gh = new GitHub(); });
after(async () => { await br?.close(); srv?.close(); });

async function phone(o = {}) {
  const c = await br.newContext({ viewport: { width: 390, height: 844 }, locale: 'de-DE', timezoneId: 'Europe/Berlin', serviceWorkers: o.sw ? 'allow' : 'block' }), p = await c.newPage();
  p.on('pageerror', e => errors.push(String(e)));
  p.on('console', m => { if (/Content Security Policy/.test(m.text())) errors.push(m.text()); });
  await c.route('https://api.github.com/**', async r => { const q = r.request(), [s, b] = gh.handle(q.method(), q.url(), q.postData(), q.headers().authorization); await r.fulfill({ status: s, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify(b) }); });
  if (!o.sw) await c.route(/\/app\.js/, r => { const s = fs.readFileSync(ROOT + '/app.js', 'utf8').trimEnd(); assert.ok(s.endsWith('}')); return r.fulfill({ contentType: 'text/javascript', body: s.slice(0, -1) + HOOK }); });
  p.setDefaultTimeout(12000); await p.goto(srv.url); await p.click('[data-os="android"]'); return p;
}
async function connect(p, neu, pw = PW) {
  await p.click(neu ? '[data-ob="new"]' : '[data-ob="again"]');
  if (neu) { await p.click('[data-gerok="0"]'); await p.click('[data-obnext]'); await p.click('[data-obnext]'); }
  await p.fill('#cn_repo', REPO); await p.fill('#cn_tok', TOKEN); await p.fill('#cn_pw', pw); if (neu) await p.fill('#cn_pw2', pw);
  await p.click('[data-connect]'); await p.waitForSelector('[data-lock="pin"]', { timeout: 60000 });
}
const lock = async p => { await p.fill('#lk_pin', '246810'); await p.fill('#lk_pin2', '246810'); await p.click('[data-lock="pin"]'); };
const T = (p, f, a) => p.evaluate(f, a), sync = p => T(p, () => __t.sync());
// Wartet, bis die Zahl der noch nicht übertragenen Änderungen passt
async function until(p, ok) { for (let i = 0; i < 200; i++) { if (ok(await T(p, () => __t.pend()))) return; await p.waitForTimeout(100); } assert.fail('Übertragung hängt'); }
let A, B;

test('Haushalt gründen: verschlüsselt, ohne Klartext bei GitHub', { timeout: 120000 }, async () => {
  A = await phone();
  await connect(A, true); await lock(A);
  await A.fill('[data-su="0"]', 'Person Eins'); await A.click('[data-suadd="adult"]'); await A.fill('[data-su="1"]', 'Person Zwei'); await A.click('[data-setup]');
  await A.waitForFunction(() => __t.view() === 'willkommen');
  await T(A, () => __t.put('expenses', 'e1', { title: 'Wocheneinkauf', amount: 42, date: '2026-01-05', paidBy: __t.S.hh.members[0].id, split: 'key' }));
  assert.ok(gh.files.size > 3); for (const [k, b] of gh.files) assert.ok(!/Wocheneinkauf|Person|test-?passwort/i.test(k + b.toString('latin1')), k);
});
test('Falsches Passwort kommt nicht hinein', { timeout: 120000 }, async () => {
  const p = await phone(); await p.click('[data-ob="again"]'); await p.fill('#cn_repo', REPO); await p.fill('#cn_tok', TOKEN); await p.fill('#cn_pw', 'falsch-falsch-falsch'); await p.click('[data-connect]');
  await p.waitForFunction(() => /Falsches Haushalts-Passwort/.test(document.querySelector('#cn_msg').textContent), null, { timeout: 60000 }); await p.context().close();
});
test('Zweites Handy sieht dieselben Daten', { timeout: 120000 }, async () => {
  B = await phone(); await connect(B); await lock(B); await B.waitForSelector('[data-iam]'); await B.locator('[data-iam]').nth(1).click();
  assert.equal(await T(B, () => __t.S.expenses.find(x => x.id === 'e1').amount), 42);
});
test('Beide ändern denselben Eintrag, eines davon offline: beide Änderungen bleiben', { timeout: 60000 }, async () => {
  await B.context().setOffline(true);
  await T(B, () => { __t.put('expenses', 'e1', { ...__t.S.expenses.find(x => x.id === 'e1'), note: 'mit Pfand' }); __t.put('todos', 't1', { title: 'Offline erfasst', ts: 1 }); });
  await until(B, n => n >= 2);
  await T(A, () => __t.put('expenses', 'e1', { ...__t.S.expenses.find(x => x.id === 'e1'), title: 'Großeinkauf' }));
  await T(A, () => __t.put('expenses', 'e2', { title: 'Neu', amount: 5, date: '2026-01-06', paidBy: __t.S.hh.members[0].id }));
  await B.context().setOffline(false); await sync(B); await until(B, n => n === 0); await sync(A);
  for (const p of [A, B]) assert.deepEqual(await T(p, () => { const e = __t.S.expenses.find(x => x.id === 'e1'); return [e.title, e.note, e.amount, __t.S.expenses.some(x => x.id === 'e2'), __t.S.todos.some(x => x.id === 't1')]; }), ['Großeinkauf', 'mit Pfand', 42, true, true]);
});
test('Gleichzeitiges Speichern: 20 Einträge von zwei Handys, keiner fehlt', { timeout: 120000 }, async () => {
  const add = (p, k) => T(p, async k => { for (let i = 0; i < 10; i++) await __t.put('todos', k + i, { title: k + i, ts: i }); }, k);
  await Promise.all([add(A, 'a'), add(B, 'b')]); await sync(A); await sync(B);
  for (const p of [A, B]) assert.equal(await T(p, () => __t.S.todos.filter(x => /^[ab]\d$/.test(x.id)).length), 20);
});
test('GitHub antwortet mit Fehler: Eintrag bleibt auf dem Gerät und geht später raus', { timeout: 60000 }, async () => {
  gh.fail = m => m === 'PUT' ? 500 : 0; await T(A, () => __t.put('todos', 'f1', { title: 'trotzdem da', ts: 3 }));
  assert.ok(await T(A, () => __t.pend()) > 0); gh.fail = null; await sync(A); await until(A, n => n === 0);
  await sync(B); assert.ok(await T(B, () => __t.S.todos.some(x => x.id === 'f1')));
});
test('Neustart: PIN öffnet, falsche PIN nicht, Daten sind ohne Netz da', { timeout: 60000 }, async () => {
  await A.reload(); await A.fill('#ul_pin', '111111'); await A.click('[data-unlock="pin"]'); await A.waitForFunction(() => /Falsche PIN/.test(document.querySelector('#ul_msg').textContent));
  gh.fail = () => 500; await A.fill('#ul_pin', '246810'); await A.click('[data-unlock="pin"]'); await A.waitForFunction(() => __t.S.expenses.some(x => x.id === 'e2')); gh.fail = null;
});
test('Alle Hauptseiten öffnen ohne Fehler', { timeout: 60000 }, async () => {
  const views = [...new Set([...fs.readFileSync(ROOT + '/app.js', 'utf8').matchAll(/(?:^|[;\n])V\.(\w+)=/g)].map(m => m[1]))]; assert.ok(views.length > 15, 'gefunden: ' + views.length);
  for (const v of views) { const n = errors.length; await A.evaluate(v => { location.hash = v; }, v); await A.waitForTimeout(60); assert.ok((await A.textContent('#main')).trim().length > 5, v + ' ist leer'); assert.deepEqual(errors.slice(n), [], v); }
});
test('Notizprogramm: Knopf zum Dashboard nur nach dem Einschalten und nur auf diesem Gerät', { timeout: 60000 }, async () => {
  const LINK = 'a[href^="obsidian://mein-dashboard"]', go = async (p, v) => { await p.evaluate(v => { location.hash = v; }, v); await p.waitForTimeout(100); };
  const setup = async (vault, on) => { await A.evaluate(() => { const b = document.createElement('button'); b.dataset.wzset = ''; document.body.append(b); b.click(); b.remove(); }); await A.fill('#f_v', vault); await A.setChecked('#f_db', on); await A.click('[data-ffok]'); await A.waitForFunction(() => __t.view() === 'wissen' && !document.querySelector('#f_v')); };
  await setup('Test & Vault', false); assert.equal(await A.locator(LINK).count(), 0);
  await setup('Test & Vault', true);
  for (const v of ['wissen', 'mehr']) { await go(A, v); assert.equal(await A.locator('#main ' + LINK).count(), 1, v); assert.equal(await A.locator('#main ' + LINK).getAttribute('href'), 'obsidian://mein-dashboard?vault=Test%20%26%20Vault'); assert.equal(await A.locator('#main ' + LINK).getAttribute('target'), null); }
  await go(B, 'mehr'); assert.equal(await B.locator(LINK).count(), 0);
  if (process.env.SHOT) for (const v of ['mehr', 'wissen']) { await go(A, v); await A.screenshot({ path: process.env.SHOT + v + '.png' }); }
  await A.evaluate(() => localStorage.removeItem('wz')); await go(A, 'start');
});
test('Notizprogramm: Eigenes automatisch in einen Ordner, Fremdes, Namen und Geld nicht', { timeout: 60000 }, async () => {
  await A.evaluate(() => localStorage.setItem('wz', JSON.stringify({ v: 'Test', w: 'Geheimwort' })));
  if ((process.env.BROWSER || 'chromium') !== 'chromium') { await A.evaluate(() => { location.hash = 'wissen'; }); await A.waitForSelector('text=Geht nur am Computer'); await A.evaluate(() => localStorage.removeItem('wz')); return; }
  await T(A, async () => {
    const [ich, zwei] = __t.S.hh.members.map(m => m.id), G = (id, title, note, by) => __t.put('goals', id, { title, note, by, ts: 1 });
    await G('w1', 'Garten anlegen', 'Beet im Hof', ich); await G('w2', 'Fremdes Vorhaben', 'nicht meins', zwei); await G('w3', 'Reise planen', 'mit Person Zwei', ich); await G('w4', 'Etwas mit Geheimwort', 'x', ich);
    await __t.put('goals', 'w5', { title: 'Herkunft unklar', note: 'ohne Angabe', ts: 1 });
    await __t.put('todos', 'ws1', { goal: 'w1', title: 'Erde holen', by: ich }); await __t.put('todos', 'ws2', { goal: 'w1', title: 'Schritt von anderen', by: zwei });
    await __t.put('contracts', 'wc', { title: 'Stromvertrag', payer: ich, cost: 50, interval: 'm' });
    window.showDirectoryPicker = async () => (await navigator.storage.getDirectory()).getDirectoryHandle('ziel', { create: true });
  });
  const read = () => T(A, async () => { const o = {}, d = await showDirectoryPicker(); for await (const [n, h] of d.entries()) o[n] = await (await h.getFile()).text(); return o; });
  const write = (n, t) => T(A, async ([n, t]) => { const w = await (await (await showDirectoryPicker()).getFileHandle(n)).createWritable(); await w.write(t); await w.close(); }, [n, t]);
  const note = t => T(A, async t => { await __t.put('goals', 'w1', { ...__t.S.goals.find(g => g.id === 'w1'), note: t }); await __t.wa(); }, t);
  for (const v of ['start', 'wissen']) { await A.evaluate(v => { location.hash = v; }, v); await A.waitForTimeout(100); assert.equal(await A.locator('#main [data-wzaset]').count(), v === 'wissen' ? 1 : 0, v); } // nur dort, nicht auf der Startseite
  await A.click('[data-wzaset]'); await A.click('[data-wzapick]'); await A.waitForSelector('[data-wzaoff]');
  await A.waitForFunction(() => JSON.parse(localStorage.getItem('wza') || '{}').at);
  let F = await read(); const n = Object.keys(F).find(x => x.startsWith('Garten-anlegen_')); assert.ok(n);
  const all = JSON.stringify(F); assert.ok(!/Fremdes|unklar|Reise|Geheimwort|Stromvertrag|von anderen/.test(all), all); assert.match(F[n], /\nupload: nein\n/); assert.match(F[n], /Erde holen/);
  await note('Beet im Vorgarten'); assert.match((await read())[n], /Vorgarten/); // Änderung in der App kommt an
  const eigen = (await read())[n] + '\nMein Zusatz'; await write(n, eigen); await note('Noch einmal anders'); assert.equal((await read())[n], eigen); // in Obsidian Geändertes bleibt
  await T(A, async n => (await showDirectoryPicker()).removeEntry(n), n); await T(A, () => __t.wa()); assert.ok(!(n in await read())); // Weggeräumtes bleibt weg
  await A.check('[data-wzag]'); await A.waitForFunction(async () => { for await (const [n] of (await showDirectoryPicker()).entries()) if (n.startsWith('Meine-Verträge_')) return true; });
  if (process.env.SHOT) await A.screenshot({ path: process.env.SHOT + 'auto.png' });
  await A.click('[data-wzaoff]'); const vor = await read(); await T(A, () => __t.wa()); assert.deepEqual(await read(), vor);
  await A.evaluate(() => { localStorage.removeItem('wz'); location.hash = 'start'; });
});
test('Fotos: Aufnahmeort fällt weg, Unlesbares wird nicht hochgeladen', { timeout: 30000 }, async () => {
  await sync(A);
  const r = await T(A, async () => {
    const c = document.createElement('canvas'); c.width = 60; c.height = 30; c.getContext('2d').fillRect(0, 0, 60, 30);
    const j = new Uint8Array(await (await new Promise(r => c.toBlob(r, 'image/jpeg'))).arrayBuffer());
    // Zusatzdaten wie vom Handy (APP1, Exif) direkt hinter dem Dateianfang einsetzen
    const x = new TextEncoder().encode('Exif\0\0MM\0*\0\0\0\bGEHEIMER-ORT'), n = x.length + 2;
    const f = new File([j.subarray(0, 2), new Uint8Array([255, 225, n >> 8, n & 255]), x, j.subarray(2)], 'a.jpg', { type: 'image/jpeg' });
    const ok = await __t.upload(f), bad = await __t.upload(new File(['GEHEIMER-ORT'], 'b.heic', { type: 'image/heic' }));
    const has = u => new TextDecoder('latin1').decode(new Uint8Array(u)).includes('GEHEIMER-ORT');
    return { vorher: has(await f.arrayBuffer()), nachher: has(await __t.raw(ok.id)), jpg: (await __t.raw(ok.id)).slice(0, 2), bad, toast: [...document.querySelectorAll('.toast')].pop().textContent };
  });
  assert.deepEqual([r.vorher, r.nachher, r.jpg, r.bad], [true, false, [255, 216], null]); assert.match(r.toast, /nicht lesen/);
});
test('Kontoauszug im CAMT-Format', async () => {
  const x = '<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"><BkToCstmrAcctRpt><Rpt><Ntry><Amt Ccy="EUR">12.50</Amt><CdtDbtInd>DBIT</CdtDbtInd><BookgDt><Dt>2026-01-02</Dt></BookgDt><NtryDtls><TxDtls><RltdPties><Cdtr><Pty><Nm>Laden A</Nm></Pty></Cdtr></RltdPties><RmtInf><Ustrd>Einkauf</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry></Rpt></BkToCstmrAcctRpt></Document>';
  assert.deepEqual(await T(A, x => { const r = detectImport('a.xml', x); return [r.kind, r.tx[0].amount, r.tx[0].name, r.tx[0].date]; }, x), ['bank', -12.5, 'Laden A', '2026-01-02']);
});
test('Alte Startseite mit neuer App: Rechenkern wird nachgeladen', { timeout: 30000 }, async () => {
  const c = await br.newContext({ serviceWorkers: 'block' }), p = await c.newPage(); await c.route(srv.url, r => r.fulfill({ contentType: 'text/html', body: fs.readFileSync(ROOT + '/index.html', 'utf8').replace(/<script src="kern.js"><\/script>\n/, '') }));
  await p.goto(srv.url); await p.waitForSelector('[data-os]'); await c.close();
});
test('Hinweis auf neue Version, ohne von selbst neu zu laden', { timeout: 30000 }, async () => {
  const c = await br.newContext({ serviceWorkers: 'block' }), p = await c.newPage(); let v = 'zuhause-v1'; await c.route(/sw\.js$/, r => r.fulfill({ contentType: 'text/javascript', body: `const C='${v}';` })); await c.clock.install();
  await p.goto(srv.url); await p.waitForSelector('[data-os]'); await p.waitForTimeout(200);
  v = 'zuhause-v2'; await c.clock.fastForward('11:00'); await p.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); await p.waitForFunction(() => /neue Version/.test(document.querySelector('.toast')?.textContent || '')); await c.close();
});
test('Startet offline aus dem Speicher des Handys', { timeout: 60000 }, async () => {
  // Eigener Server, der danach wirklich weg ist. Der Offline-Schalter des Testwerkzeugs sperrt in Firefox auch den Speicher
  const alt = srv, eigen = srv = await serve(ROOT); let p; try { p = await phone({ sw: true }); } finally { srv = alt; }
  await p.evaluate(async () => { await navigator.serviceWorker.register('sw.js'); await navigator.serviceWorker.ready; });
  await p.waitForFunction(() => navigator.serviceWorker.controller); eigen.close(); await assert.rejects(fetch(eigen.url));
  await p.reload(); await p.waitForSelector('[data-ob="new"]'); await p.context().close();
});
test('Passwort ändern: bei Abbruch bleibt alles lesbar, danach gilt nur das neue', { timeout: 120000 }, async () => {
  const neu = 'Nöues-Passwort 2027!x', conn = async pw => { const p = await phone(); await p.click('[data-ob="again"]'); await p.fill('#cn_repo', REPO); await p.fill('#cn_tok', TOKEN); await p.fill('#cn_pw', pw); await p.click('[data-connect]'); await p.waitForFunction(() => document.querySelector('[data-lock="pin"]') || /Falsch|fehl/.test(document.querySelector('#cn_msg')?.textContent || ''), null, { timeout: 60000 }); const ok = await p.locator('[data-lock="pin"]').count(); await p.context().close(); return !!ok; };
  const foto = await T(A, async () => { const c = document.createElement('canvas'); c.width = c.height = 20; return (await __t.upload(new File([await new Promise(r => c.toBlob(r, 'image/jpeg'))], 'a.jpg', { type: 'image/jpeg' }))).id; });
  const lesbar = p => T(p, async id => { try { await __t.raw(id); return true; } catch { return false; } }, foto), stand = () => [...gh.files].map(([k, b]) => k + gh.sha(b)).sort();
  const go = async (a, b = a) => { await A.evaluate(() => { location.hash = 'haushalt'; }); await A.fill('#rk_pw', a); await A.fill('#rk_pw2', b); await A.click('[data-rekey]'); }, sagt = re => A.waitForFunction(s => new RegExp(s).test(document.querySelector('#rk_msg')?.textContent || ''), re, { timeout: 60000 });
  await sync(A); await until(A, n => n === 0);
  await go(neu + ' '); await sagt('Leerzeichen');
  const vor = stand(); let n = 0; gh.fail = m => m === 'POST' && ++n > 2 ? 404 : 0; await go(neu); await sagt('Abgebrochen'); gh.fail = null;
  assert.deepEqual(stand(), vor); await sync(B); for (const p of [A, B]) assert.ok(await lesbar(p)); assert.ok(!await conn(neu));
  gh.fail = m => { if (m === 'PATCH') gh.files.set('zwischen.txt', Buffer.from('x')); return 0; }; await go(neu); await sagt('hat jemand etwas gespeichert'); gh.fail = null; assert.ok(await lesbar(A));
  const zahl = await T(A, () => __t.S.todos.length); await go(neu); await A.waitForSelector('[data-lock="pin"]', { timeout: 60000 }); await lock(A); await A.waitForFunction(() => __t.S.hh);
  assert.ok(await lesbar(A)); assert.ok(!await conn(PW)); assert.ok(await conn(neu)); assert.ok(await conn(' ' + neu.normalize('NFD') + ' '));
  await T(A, () => __t.put('todos', 'nach', { title: 'nach dem Wechsel', ts: 9 })); await until(A, n => n === 0); await sync(A); assert.equal(await T(A, () => __t.S.todos.length), zahl + 1);
  const C = await phone(); await connect(C, false, neu); await lock(C); await C.waitForSelector('[data-iam]'); await C.locator('[data-iam]').first().click(); assert.ok(await lesbar(C)); assert.equal(await T(C, () => __t.S.todos.length), zahl + 1); await C.context().close();
});
test('Keine Skriptfehler und keine Verstöße gegen die Sicherheitsregel', () => assert.deepEqual(errors, []));
