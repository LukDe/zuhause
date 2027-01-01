// Nachgestelltes GitHub: nur im Speicher, mit denselben Regeln für Versionen (sha) wie das echte.
import crypto from 'node:crypto';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
export const TOKEN = 'github_pat_test', REPO = 'test/daten';
export class GitHub {
  constructor() { this.files = new Map([['README.md', Buffer.from('x')]]); this.log = []; this.fail = null; }
  sha(b) { return crypto.createHash('sha1').update('blob ' + b.length + '\0').update(b).digest('hex'); }
  handle(method, url, body, auth) {
    const p = new URL(url).pathname.replace('/repos/' + REPO, '');
    this.log.push(method + ' ' + p);
    if (auth !== 'Bearer ' + TOKEN) return [401, {}];
    const f = this.fail?.(method, p); if (f) return [f, {}];
    if (method === 'GET' && p === '') return [200, { private: true, default_branch: 'main' }];
    // Mehrere Dateien in einer einzigen Änderung (Passwortwechsel). Der Stand ist die Prüfsumme aller Dateien
    const J = () => JSON.parse(body), head = () => this.sha(Buffer.from([...this.files].map(([k, b]) => k + this.sha(b)).sort().join()));
    if (method === 'GET' && p.startsWith('/git/ref/')) return [200, { object: { sha: head() } }];
    if (method === 'GET' && p.startsWith('/git/commits/')) return [200, { tree: { sha: 'baum' } }];
    if (method === 'POST' && p === '/git/blobs') { const b = Buffer.from(J().content, 'base64'); (this.old ??= new Map()).set(this.sha(b), b); return [201, { sha: this.sha(b) }]; }
    if (method === 'POST' && p === '/git/trees') { this.neu = J().tree; for (const t of this.neu) if (t.sha === null ? !this.files.has(t.path) : !this.old.has(t.sha)) return [422, {}]; return [201, { sha: 'baum2' }]; }
    if (method === 'POST' && p === '/git/commits') { this.eltern = J().parents[0]; return [201, { sha: 'neu' }]; }
    if (method === 'PATCH' && p.startsWith('/git/refs/')) { if (this.eltern !== head()) return [422, {}]; for (const [k, b] of this.files) this.old.set(this.sha(b), b); for (const t of this.neu) if (t.sha) this.files.set(t.path, this.old.get(t.sha)); else this.files.delete(t.path); return [200, {}]; }
    if (method === 'GET' && p.startsWith('/git/trees/')) return [200, { tree: [...this.files].map(([k, b]) => ({ path: k, type: 'blob', sha: this.sha(b) })) }];
    if (method === 'GET' && p.startsWith('/git/blobs/')) { const s = p.split('/').pop(); this.old ??= new Map(); const b = [...this.files.values()].find(x => this.sha(x) === s) || this.old.get(s); return b ? [200, { content: b.toString('base64') }] : [404, {}]; }
    if (method === 'PUT' && p.startsWith('/contents/')) {
      const k = p.slice(10), j = JSON.parse(body), cur = this.files.get(k);
      if (cur && !j.sha) return [422, {}];
      if (cur ? j.sha !== this.sha(cur) : j.sha) return [409, {}];
      const b = Buffer.from(j.content, 'base64'); if (cur) (this.old ??= new Map()).set(this.sha(cur), cur); this.files.set(k, b);
      return [cur ? 200 : 201, { content: { sha: this.sha(b) } }];
    }
    return [404, {}];
  }
}
const MIME = { html: 'text/html', js: 'text/javascript', mjs: 'text/javascript', wasm: 'application/wasm', webmanifest: 'application/manifest+json', woff2: 'font/woff2', png: 'image/png' };
export function serve(root) {
  return new Promise(res => { const s = http.createServer((q, r) => { let p = decodeURIComponent(q.url.split('?')[0]); if (p.endsWith('/')) p += 'index.html'; const f = path.join(root, path.normalize(p));
    if (!f.startsWith(root) || !fs.existsSync(f)) { r.writeHead(404); return r.end(); }
    r.writeHead(200, { 'content-type': MIME[f.split('.').pop()] || 'application/octet-stream', 'cache-control': 'no-store' }); fs.createReadStream(f).pipe(r); }).listen(0, '127.0.0.1', () => res({ url: 'http://localhost:' + s.address().port + '/', close: () => { s.close(); s.closeAllConnections(); } })); });
}
