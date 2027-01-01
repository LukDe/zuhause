// Schutz vor dem Veröffentlichen: Dateien vollständig, offline verfügbar, keine Zugänge im Code.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { execSync } from 'node:child_process';
const R = new URL('../', import.meta.url).pathname, rd = f => fs.readFileSync(R + f, 'utf8');
test('Alles, was der Service Worker vorlädt, gibt es', () => {
  for (const f of rd('sw.js').matchAll(/'([\w./-]+\.(?:js|html|webmanifest|woff2|png|wasm|gz))'/g)) assert.ok(fs.existsSync(R + f[1]), f[1]);
});
test('Alle eingebundenen Skripte sind auch offline da', () => {
  for (const h of ['index.html', 'notfall.html']) for (const m of rd(h).matchAll(/<script[^>]* src="([^"]+)"/g)) assert.ok(rd('sw.js').includes(`'${m[1]}'`), m[1]);
});
test('Der Rechenkern lädt vor der App', () => { const h = rd('index.html'); assert.ok(h.indexOf('"kern.js"') > 0 && h.indexOf('"kern.js"') < h.indexOf('"app.js"')); });
test('Die Sicherheitsregel erlaubt keine fremden oder eingebetteten Skripte', () => {
  const c = rd('index.html').match(/script-src ([^;"]+)/)[1]; assert.equal(c.trim(), "'self' 'wasm-unsafe-eval'");
  assert.ok(!/<script(?![^>]* src=)/.test(rd('index.html')) && !/\son(click|load|error|change)=/.test(rd('index.html')));
});
test('Kein Funktionsname doppelt: Die spätere Funktion würde die frühere still ersetzen', () => {
  const n = ['kern.js', 'firma.js', 'steuer.js', 'app.js'].flatMap(f => [...rd(f).matchAll(/^(?:async )?function\*? ?([\w$]+)/gm)].map(m => m[1]));
  assert.ok(n.length > 100); assert.deepEqual(n.filter((x, i) => n.indexOf(x) !== i), []);
});
test('Keine Zugänge, IBANs oder Schlüssel im Code', () => {
  for (const f of execSync('git ls-files', { cwd: R, encoding: 'utf8' }).split('\n').filter(f => /\.(m?js|html|md|yml|webmanifest)$/.test(f) && !f.startsWith('vendor/'))) {
    const s = rd(f); assert.ok(!/github_pat_\w{30,}|ghp_\w{30,}|sk-ant-\w{10,}|BEGIN (RSA |EC )?PRIVATE KEY/.test(s), f); assert.ok(!/\bDE\d{2} ?(\d{4} ?){4}\d{2}\b/.test(s), f + ': IBAN');
  }
});
