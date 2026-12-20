// Liest die Kalender, filtert "nicht zuhause"-Termine und verschlüsselt sie mit dem
// öffentlichen Schlüssel der App (pub.json). Nur die App kann sie wieder lesen.
import fs from 'node:fs';
import crypto from 'node:crypto';
import IcalExpander from 'ical-expander';

const home = (process.env.WOHNORT || '').trim().toLowerCase();
const online = /teams|zoom|webex|online|skype|meet\.google|virtuell|remote|homeoffice/i;
const from = new Date(Date.now() - 864e5), to = new Date(Date.now() + 70 * 864e5);
const items = [];

for (const [p, url] of [1, 2, 3, 4, 5, 6].map(i => [String(i), process.env['ICS_' + i]])) {
  if (!url) continue;
  const res = await fetch(url);
  if (!res.ok) { console.log(`Kalender ${p}: HTTP ${res.status}`); continue; }
  const ics = await res.text();
  const exp = new IcalExpander({ ics, maxIterations: 2000 });
  const { events, occurrences } = exp.between(from, to);
  const all = [
    ...events.map(e => ({ e, s: e.startDate, en: e.endDate })),
    ...occurrences.map(o => ({ e: o.item, s: o.startDate, en: o.endDate })),
  ];
  for (const { e, s, en } of all) {
    const loc = String(e.location || '').trim();
    const status = String(e.component.getFirstPropertyValue('x-microsoft-cdo-busystatus') || '').toUpperCase();
    const transp = String(e.component.getFirstPropertyValue('transp') || '').toUpperCase();
    if (transp === 'TRANSPARENT' && status !== 'OOF') continue;          // "frei" eingetragen
    const away = status === 'OOF' || (loc && !online.test(loc) && (!home || !loc.toLowerCase().includes(home)));
    if (!away) continue;
    items.push({ p, s: s.toJSDate().toISOString(), e: en.toJSDate().toISOString(), allday: s.isDate, ort: status === 'OOF' && !loc ? 'abwesend' : loc.slice(0, 80) });
  }
}
items.sort((x, y) => x.s.localeCompare(y.s));

const plain = JSON.stringify({ items });
const hash = crypto.createHash('sha256').update(plain).digest('hex');
fs.mkdirSync('work', { recursive: true });
if (fs.existsSync('work/away.hash') && fs.readFileSync('work/away.hash', 'utf8') === hash) { console.log('Keine Änderung'); process.exit(0); }

const pub = JSON.parse(fs.readFileSync('pub.json', 'utf8'));
const key = crypto.createPublicKey({ key: Buffer.from(pub.spki, 'base64'), format: 'der', type: 'spki' });
const aes = crypto.randomBytes(32), iv = crypto.randomBytes(12);
const c = crypto.createCipheriv('aes-256-gcm', aes, iv);
c.setAAD(Buffer.from('work'));
const body = JSON.stringify({ items, at: new Date().toISOString() });
const ct = Buffer.concat([c.update(body, 'utf8'), c.final(), c.getAuthTag()]);
const k = crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, aes);
fs.writeFileSync('work/away.bin', JSON.stringify({ k: k.toString('base64'), iv: iv.toString('base64'), ct: ct.toString('base64') }));
fs.writeFileSync('work/away.hash', hash);
console.log(`${items.length} Termine verschlüsselt gespeichert`);
