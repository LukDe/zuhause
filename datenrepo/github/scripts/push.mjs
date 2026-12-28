// Verschickt fällige Benachrichtigungen (Web Push, RFC 8291 + VAPID RFC 8292) – ohne Fremdpakete.
// Liest:  push/vapid.json (Schlüssel), push/subs/*.json (Geräte), push/q/*.json (Warteschlange)
// Inhalte in der Warteschlange sind mit dem Haushalts-Benachrichtigungsschlüssel verschlüsselt.
// Dieser Job sieht sie nie im Klartext – er reicht sie nur ans Gerät weiter (zusätzlich Ende-zu-Ende verschlüsselt).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const D = 'push', now = Date.now();
const rd = f => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return null; } };
const ls = d => { try { return fs.readdirSync(d).filter(f => f.endsWith('.json')).map(f => path.join(d, f)); } catch { return []; } };
const b64u = b => Buffer.from(b).toString('base64url');
const unb64u = s => Buffer.from(String(s), 'base64url');

const vapid = rd(path.join(D, 'vapid.json'));
if (!vapid?.jwk?.d) { console.log('Keine VAPID-Schlüssel – nichts zu tun.'); process.exit(0); }
const vKey = crypto.createPrivateKey({ key: { kty: 'EC', crv: 'P-256', ...vapid.jwk }, format: 'jwk' });

function hkdf(salt, ikm, info, len) {
  const prk = crypto.createHmac('sha256', salt).update(ikm).digest();
  return crypto.createHmac('sha256', prk).update(Buffer.concat([info, Buffer.from([1])])).digest().subarray(0, len);
}
export function encrypt(payload, p256dh, auth) {
  const ua = unb64u(p256dh), sec = unb64u(auth);
  const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();
  const as = ecdh.getPublicKey(), shared = ecdh.computeSecret(ua);
  const ikm = hkdf(sec, shared, Buffer.concat([Buffer.from('WebPush: info\0'), ua, as]), 32);
  const salt = crypto.randomBytes(16);
  const cek = hkdf(salt, ikm, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
  const nonce = hkdf(salt, ikm, Buffer.from('Content-Encoding: nonce\0'), 12);
  const c = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([c.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([as.length]), as, ct]);
}
// Apple lehnt Platzhalter wie .invalid oder localhost als Absender ab (403 BadJwtToken). Eine https-Adresse geht überall.
const SUB = /^https:\/\/[^/]+\.[a-z]{2,}/i.test(vapid.sub || '') ? vapid.sub : `https://${(process.env.GITHUB_REPOSITORY_OWNER || 'www').toLowerCase()}.github.io/`;
function jwt(aud) {
  const h = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const p = b64u(JSON.stringify({ aud, exp: Math.floor(now / 1000) + 12 * 3600, sub: SUB }));
  const sig = crypto.sign('sha256', Buffer.from(h + '.' + p), { key: vKey, dsaEncoding: 'ieee-p1363' });
  return h + '.' + p + '.' + b64u(sig);
}
async function send(sub, payload, ttl, urgent) {
  const u = new URL(sub.endpoint);
  const r = await fetch(sub.endpoint, { method: 'POST', headers: {
    TTL: String(ttl), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream',
    Urgency: urgent ? 'high' : 'normal', Authorization: `vapid t=${jwt(u.origin)}, k=${vapid.pub}` },
    body: encrypt(payload, sub.keys.p256dh, sub.keys.auth) });
  let why = ''; if (r.status >= 400) try { const t = await r.text(); why = String((JSON.parse(t) || {}).reason || '').slice(0, 60); } catch {}
  return { st: r.status, why };
}

async function main() {
const subs = ls(path.join(D, 'subs')).map(f => ({ f, ...rd(f) })).filter(s => s.endpoint && s.keys);
const sentF = path.join(D, 'sent.json'), sent = rd(sentF) || {};
let changed = false, n = 0, good = 0, bad = null;
for (const f of ls(path.join(D, 'q'))) {
  const q = rd(f), id = path.basename(f, '.json');
  if (!q) { fs.rmSync(f); changed = true; continue; }
  const at = Date.parse(q.at || 0) || 0;
  if (at > now) continue;                       // noch nicht fällig
  changed = true;
  if (sent[id] || now - at > 2 * 864e5) { fs.rmSync(f); continue; } // schon verschickt oder zu alt
  let again = false, reached = false;
  const to = Array.isArray(q.to) ? q.to : ['*'];
  for (const s of subs) {
    if (!to.includes('*') && !to.includes(s.m)) continue;
    if (q.not && q.not === s.m) continue;
    try {
      const { st, why } = await send(s, q.p, q.ttl || 86400, !!q.urgent);
      if (st === 404 || st === 410) { fs.rmSync(s.f, { force: true }); console.log('Gerät abgemeldet'); }
      else if (st >= 400) { console.log('Push-Dienst antwortet', st, why); bad = { st, why }; if (st >= 500 || st === 429) again = true; }
      else { n++; good++; reached = true; }
    } catch (e) { console.log('Fehler beim Senden', e.message); bad = { st: 0, why: 'netz' }; again = true; }
  }
  // Nur bei Störungen des Push-Dienstes später nochmal, und nie doppelt an Geräte, die es schon haben
  if (again && !reached && now - at < 6 * 36e5) continue;
  fs.rmSync(f); sent[id] = now;
}
// Auslöser für Orte: push/go/<Code>-<Zeit>.json nennt nur einen Code, die Meldungen dazu liegen verschlüsselt in push/ort/
const los = new Set();
for (const f of ls(path.join(D, 'go'))) {
  const m = /^([a-z0-9]{4,16})-(\d+)$/.exec(path.basename(f, '.json'));
  fs.rmSync(f); changed = true;
  if (m && now - Number(m[2]) < 6 * 36e5 && !(now - (sent['ort-' + m[1]] || 0) < 20 * 6e4)) los.add(m[1]);
}
for (const c of los) {
  for (const f of ls(path.join(D, 'ort'))) {
    const b = path.basename(f, '.json');
    if (b !== c && !b.startsWith(c + '-')) continue;
    for (const q of (rd(f) || {}).q || []) {
      if (q.ab && now < q.ab || q.bis && now > q.bis) continue;
      for (const s of subs) {
        if (!(q.to || []).includes(s.m)) continue;
        try {
          const { st, why } = await send(s, q.p, 6 * 3600, true);
          if (st === 404 || st === 410) fs.rmSync(s.f, { force: true });
          else if (st >= 400) { console.log('Push-Dienst antwortet', st, why); bad = { st, why }; }
          else { n++; good++; sent['ort-' + c] = now; }
        } catch (e) { console.log('Fehler beim Senden', e.message); bad = { st: 0, why: 'netz' }; }
      }
    }
  }
}
for (const [k, t] of Object.entries(sent)) if (now - t > 14 * 864e5) { delete sent[k]; changed = true; }
if (changed) fs.writeFileSync(sentF, JSON.stringify(sent));
if (good || bad) fs.writeFileSync(path.join(D, 'status.json'), JSON.stringify({ at: now, ok: good, ...(bad || {}) })); // ohne Inhalte, damit die App Fehler zeigen kann
console.log(n + ' Benachrichtigungen verschickt');
}
export { jwt };
if (process.argv[2] !== 'selftest') await main();
