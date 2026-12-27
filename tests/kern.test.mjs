// Rechenkern ohne Browser: Abgleich, Import, Belege, Energie.   node --test tests/kern.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(new URL('../kern.js', import.meta.url), 'utf8');
const ctx = vm.createContext({ TextDecoder, Uint8Array });
vm.runInContext(src + ';globalThis.K={num,ymd,merge3,mgV,csvParse,numDE,dateAny,detectImport,icsParse,parseReceipt,enW,readText}', ctx);
const K = ctx.K, plain = x => JSON.parse(JSON.stringify(x)), eq = (a, b, m) => assert.deepEqual(plain(a), plain(b), m);
const strip = ({ _u, _by, ...x }) => x;

test('Abgleich: verschiedene Felder bleiben beide erhalten', () => {
  const b = { a: { title: 'Milch', note: '', place: '', _u: 1 } };
  const o = K.merge3('docs', { a: { ...b.a, note: 'Bio', _u: 5 } }, { a: { ...b.a, place: 'Markt', _u: 6 } }, b);
  eq(strip(o.a), { title: 'Milch', note: 'Bio', place: 'Markt' });
  assert.ok(o.a._u > 6, 'neuer als beide Fassungen');
});
test('Abgleich: dasselbe Feld, die spätere Änderung gewinnt, in beiden Richtungen gleich', () => {
  const b = { a: { t: 'x', _u: 1 } }, l = { a: { t: 'früh', _u: 5 } }, r = { a: { t: 'spät', _u: 9 } };
  assert.equal(K.merge3('docs', l, r, b).a.t, 'spät'); assert.equal(K.merge3('docs', r, l, b).a.t, 'spät');
});
test('Abgleich: Betrag und Anteile werden nie gemischt', () => {
  const b = { a: { amount: 10, split: 'key', note: '', _u: 1 } };
  const o = K.merge3('expenses', { a: { amount: 20, split: 'key', note: 'n', _u: 5 } }, { a: { amount: 10, split: 'own', note: '', _u: 9 } }, b).a;
  eq([o.amount, o.split, o.note], [10, 'own', 'n']);
});
test('Abgleich: neue Einträge beider Geräte bleiben, Gelöschtes kommt nicht zurück', () => {
  const b = { alt: { t: 1, _u: 1 }, weg: { t: 2, _u: 1 } };
  const o = K.merge3('docs', { ...b, neuL: { t: 3, _u: 4 } }, { alt: b.alt, weg: { _del: 1, _u: 3 }, neuR: { t: 5, _u: 4 } }, b);
  eq(Object.keys(o).sort(), ['alt', 'neuL', 'neuR', 'weg']); assert.equal(o.weg._del, 1);
  assert.equal(K.merge3('docs', { x: { t: 1, _u: 1 } }, {}, { x: { t: 1, _u: 1 } }).x, undefined, 'alt und unverändert: bleibt weg');
  assert.equal(K.merge3('docs', { x: { t: 2, _u: 2 } }, {}, { x: { t: 1, _u: 1 } }).x.t, 2, 'geändert: bleibt da');
});
test('Abgleich: Listen mit Kennung werden je Eintrag zusammengeführt', () => {
  const b = { l: { items: [{ id: 1, d: 0 }, { id: 2, d: 0 }], _u: 1 } };
  const o = K.merge3('lists', { l: { items: [{ id: 1, d: 1 }, { id: 2, d: 0 }], _u: 2 } }, { l: { items: [{ id: 1, d: 0 }, { id: 2, d: 0 }, { id: 3, d: 0 }], _u: 3 } }, b);
  eq(o.l.items, [{ id: 1, d: 1 }, { id: 2, d: 0 }, { id: 3, d: 0 }]);
});
test('Abgleich: 3000 zufällige Verläufe, nichts verschwindet und beide Seiten kommen zum selben Stand', () => {
  let seed = 7; const rnd = n => (seed = (seed * 48271) % 2147483647) % n, F = ['a', 'b', 'c', 'd'];
  for (let i = 0; i < 3000; i++) {
    const base = {}; for (let k = 0; k < 4; k++) base['e' + k] = { a: 0, b: 0, c: 0, d: 0, _u: 1 };
    const L = structuredClone(base), R = structuredClone(base), ch = { L: {}, R: {} };
    for (const [N, X, t0] of [['L', L, 10], ['R', R, 11]]) for (let j = 0; j < 4; j++) { const id = 'e' + rnd(4), f = F[rnd(4)], v = N + j; X[id] = { ...X[id], [f]: v, _u: t0 + j * 2 }; ch[N][id + f] = v; }
    L.nl = { a: 'L', _u: 10 }; R.nr = { a: 'R', _u: 11 };
    const x = K.merge3('docs', L, R, base), y = K.merge3('docs', R, L, base);
    for (const id of Object.keys(x)) eq(strip(x[id]), strip(y[id]), 'Lauf ' + i);
    assert.ok(x.nl && x.nr);
    for (const k of new Set([...Object.keys(ch.L), ...Object.keys(ch.R)])) { const v = x[k.slice(0, 2)][k.slice(2)]; assert.ok(v === ch.L[k] || v === ch.R[k], `Lauf ${i}: Änderung an ${k} verloren`); }
  }
});
test('Beträge und Tage aus Bankdateien', () => {
  for (const [s, n] of [['1.234,56', 1234.56], ['-12,00 €', -12], ['12,00-', -12], ['1,234.56', 1234.56], ['1.000', 1000], ['3.5', 3.5], ['(5,00)', -5]]) assert.equal(K.numDE(s), n, s);
  for (const [s, d] of [['1.2.26', '2026-02-01'], ['31.12.2026', '2026-12-31'], ['2026-03-04T10:00', '2026-03-04'], ['quatsch', '']]) assert.equal(K.dateAny(s), d, s);
});
test('Kontoauszug als CSV: Kopfzeilen davor, Anführungszeichen, Saldo', () => {
  const t = 'Kontostand am 05.01.2026;"1.050,00"\n\nBuchungstag;Verwendungszweck;Begünstigter/Zahlungspflichtiger;Betrag;Währung\n02.01.2026;"Einkauf; Filiale ""1""";Laden A;-12,50;EUR\n05.01.2026;Gehalt;Firma B;2.000,00;EUR\n';
  const r = K.detectImport('umsatz.csv', t); assert.equal(r.kind, 'bank');
  eq(r.tx.map(x => [x.date, x.amount, x.name]), [['2026-01-02', -12.5, 'Laden A'], ['2026-01-05', 2000, 'Firma B']]);
  assert.match(r.tx[0].memo, /Einkauf; Filiale "1"/); assert.equal(r.bal.amount, 1050);
});
test('Kontoauszug mit Soll- und Haben-Kennzeichen', () => {
  const r = K.detectImport('x.csv', 'Buchungstag;Name;Umsatz;S/H\n02.01.2026;A;12,50;S\n03.01.2026;B;7,00;H\n');
  eq(r.tx.map(x => x.amount), [-12.5, 7]);
});
test('Splitwise und Kalender werden erkannt', () => {
  assert.equal(K.detectImport('s.csv', 'Datum,Beschreibung,Kategorie,Kosten,Währung,P1,P2\n2026-01-01,Essen,Essen,10.00,EUR,5.00,-5.00\n').kind, 'splitwise');
  const r = K.detectImport('k.ics', 'BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;VALUE=DATE:20260105\r\nSUMMARY:Langer Ti\r\n tel\\, mit Komma\r\nEND:VEVENT\r\nEND:VCALENDAR');
  eq([r.events[0].title, r.events[0].s.d, r.events[0].s.all], ['Langer Titel, mit Komma', '2026-01-05', true]);
});
test('Kassenbon: Betrag, Datum, Steuer, Positionen', () => {
  const r = K.parseReceipt('MUSTERLADEN GMBH\nMusterweg 1\nApfel 2,49 B\nBrot 3,10 B\nSUMME EUR 5,59\nGegeben 10,00\nRückgeld 4,41\nMwSt 7% 0,37 5,22\n12.03.2026 14:11');
  eq([r.total, r.sure, r.date, r.items.length, r.vat['7']], [5.59, true, '2026-03-12', 2, 0.37]);
});
test('Energie: ein volles Jahr ergibt immer 1, der Winter wiegt schwerer', () => {
  for (const z of [{ art: 'gas' }, { art: 'gas', ww: 1 }, { art: 'strom' }, { art: 'wasser' }]) assert.ok(Math.abs(K.enW(z, '2025-01-01', '2026-01-01') - 1) < .01, z.art);
  assert.ok(K.enW({ art: 'gas' }, '2025-01-01', '2025-02-01') > 5 * K.enW({ art: 'gas' }, '2025-07-01', '2025-08-01'));
});
