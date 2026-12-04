import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { WebSocketServer } from 'ws';
import nodemailer from 'nodemailer';
import { openDb } from './db.js';
import { sha256, wrap, unwrap, safeEq } from './crypto.js';

if (existsSync('.env')) for (const l of readFileSync('.env', 'utf8').split('\n')) {
  const m = l.match(/^([A-Z_]+)=(.*)$/); if (m && !process.env[m[1]]) process.env[m[1]] = m[2];
}
function defaultMailer() { // free: any SMTP account (e.g. a Gmail app password) set in .env; without it codes print to the server log (dev only)
  if (!process.env.SMTP_HOST) return async (to, subj, text) => console.log(`[dev mail] to=${to} ${text}`);
  const t = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: +(process.env.SMTP_PORT || 587), auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
  return (to, subject, text) => t.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to, subject, text });
}
const ADMIN_PAGE = `<!doctype html><meta name=viewport content="width=device-width"><title>Admin</title><body style="font-family:sans-serif;max-width:420px;margin:40px auto"><h3>Registration code</h3><input id=t type=password placeholder="admin token" style="width:100%;padding:8px"><br><br><input id=p placeholder="+919876543210" style="width:100%;padding:8px"><br><br><button onclick="go()" style="padding:8px 16px">Get code</button><pre id=o></pre><script>async function go(){const r=await fetch('/admin/code',{method:'POST',headers:{'x-admin-token':document.getElementById('t').value},body:JSON.stringify({phone:document.getElementById('p').value.trim()})});document.getElementById('o').textContent=await r.text()}</script>`;
export async function createServer({ dbPath = process.env.DB_PATH || './data.db', serverKey = process.env.SERVER_KEY, adminToken = process.env.ADMIN_TOKEN, mailer, dbUrl = process.env.DB_URL } = {}) {
  mailer ??= defaultMailer();
  if (!serverKey || Buffer.from(serverKey, 'base64').length !== 32) throw new Error('SERVER_KEY must be 32 bytes base64');
  if (!adminToken) throw new Error('ADMIN_TOKEN required');
  const KEY = Buffer.from(serverKey, 'base64');
  const db = await openDb({ url: dbUrl, path: dbPath });
  const online = new Map(); // phone -> Set<ws>
  const json = (res, code, o) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(o)); };
  const body = (req, max = 20e6) => new Promise((ok, no) => { const a = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > max) { no(new Error('too big')); req.destroy(); } else a.push(c); });
    req.on('end', () => ok(Buffer.concat(a))); req.on('error', no); });
  const authUser = async (req) => {
    const m = (req.headers.authorization || '').match(/^Bearer (\+\d+):(.+)$/); if (!m) return null;
    const u = (await db.prepare('SELECT * FROM users WHERE phone=?').get(m[1]));
    return u && safeEq(u.token_hash, sha256(m[2])) ? u : null;
  };
  const phoneOk = (p) => /^\+\d{8,15}$/.test(p || '');

  async function deliver(to) {
    const set = online.get(to); if (!set || !set.size) return;
    for (const r of (await db.prepare('SELECT * FROM queue WHERE to_phone=? ORDER BY id').all(to))) {
      const env = unwrap(KEY, Buffer.from(r.wrapped)).toString('base64');
      for (const ws of set) ws.send(JSON.stringify({ type: 'msg', id: r.id, from: r.from_phone, ts: r.ts, envelope: env }));
    }
  }
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x'); const p = url.pathname;
      if (req.method === 'POST' && p === '/admin/allow') { // invite-only: admin lists phone + email that may register
        if (!safeEq(req.headers['x-admin-token'] || '', adminToken)) return json(res, 403, { error: 'forbidden' });
        const { phone, email } = JSON.parse(await body(req)); if (!phoneOk(phone) || !/^[^@\s]+@[^@\s]+$/.test(email || '')) return json(res, 400, { error: 'bad request' });
        (await db.prepare('INSERT OR REPLACE INTO allowed(phone,email) VALUES(?,?)').run(phone, email)); return json(res, 200, { ok: true });
      }
      if (req.method === 'POST' && p === '/admin/code') { // no-email path: admin gets a one-time code for a phone and hands it over personally
        if (!safeEq(req.headers['x-admin-token'] || '', adminToken)) return json(res, 403, { error: 'forbidden' });
        const { phone } = JSON.parse(await body(req)); if (!phoneOk(phone)) return json(res, 400, { error: 'bad request' });
        const code = String(100000 + (randomBytes(4).readUInt32BE() % 900000));
        await db.prepare('INSERT OR REPLACE INTO reg_codes(phone,code_hash,used,exp,tries,sent_at) VALUES(?,?,0,?,0,?)').run(phone, sha256(code), Date.now() + 3600e3, String(Date.now()));
        return json(res, 200, { phone, code, expiresInMinutes: 60 });
      }
      if (req.method === 'GET' && p === '/admin') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(ADMIN_PAGE); }
      if (req.method === 'GET' && p.startsWith('/m/')) { const n = p.slice(3).replace(/\D/g, '').slice(0, 15); const t = 'pcchat://m/' + n; res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<!doctype html><meta name=viewport content="width=device-width,initial-scale=1"><body style="font-family:sans-serif;text-align:center;padding:40px"><p>Open chat with +' + n + '</p><p><a href="' + t + '" style="background:#1fa855;color:#fff;padding:12px 24px;border-radius:24px;text-decoration:none">Open in app</a></p><script>location.href="' + t + '"</script>'); }
      if (req.method === 'GET' && p === '/health') return json(res, 200, { ok: true });
      if (req.method === 'POST' && p === '/register/start') { // emails a 6-digit code to the pre-approved email; same reply whether or not allowed
        const { phone } = JSON.parse(await body(req)); const a = phoneOk(phone) && (await db.prepare('SELECT email FROM allowed WHERE phone=?').get(phone));
        if (a) {
          const rc = (await db.prepare('SELECT * FROM reg_codes WHERE phone=?').get(phone));
          if (!rc || !rc.sent_at || Date.now() - Number(rc.sent_at) > 60e3) {
            const code = String(100000 + (randomBytes(4).readUInt32BE() % 900000));
            (await db.prepare('INSERT OR REPLACE INTO reg_codes(phone,code_hash,used,exp,tries,sent_at) VALUES(?,?,0,?,0,?)').run(phone, sha256(code), Date.now() + 600e3, String(Date.now())));
            await mailer(a.email, 'Your verification code', `Your code is ${code}. It expires in 10 minutes.`);
          }
        }
        return json(res, 200, { ok: true });
      }
      if (req.method === 'POST' && p === '/register') {
        const { phone, code, idPub, name } = JSON.parse(await body(req));
        if (!phoneOk(phone) || !idPub) return json(res, 400, { error: 'bad request' });
        // TEST-ONLY switch: SKIP_CODE=1 lets numbers listed in ALLOWED_PHONES register without a code, once each. Remove before real use.
        const _al = (process.env.ALLOWED_PHONES || '').split(',').map(x => x.trim());
        const skip = process.env.SKIP_CODE === '1' && (_al.includes('*') || _al.includes(phone));
        if (skip) {
          // test mode: re-registering a number replaces the old registration
          const token = randomBytes(32).toString('base64url');
          await db.prepare('INSERT OR REPLACE INTO users(phone,phone_hash,id_pub,token_hash,name,about,created) VALUES(?,?,?,?,?,?,?)').run(phone, sha256(phone), idPub, sha256(token), name || '', 'Hey there!', Date.now());
          return json(res, 200, { token });
        }
        const rc = (await db.prepare('SELECT * FROM reg_codes WHERE phone=?').get(phone));
        if (!rc || rc.used || rc.tries >= 5 || Date.now() > rc.exp) return json(res, 403, { error: 'invalid code' });
        (await db.prepare('UPDATE reg_codes SET tries=tries+1 WHERE phone=?').run(phone));
        if (!safeEq(rc.code_hash, sha256(String(code)))) return json(res, 403, { error: 'invalid code' });
        const token = randomBytes(32).toString('base64url');
        db.prepare('INSERT OR REPLACE INTO users(phone,phone_hash,id_pub,token_hash,name,about,created) VALUES(?,?,?,?,?,?,?)')
          .run(phone, sha256(phone), idPub, sha256(token), name || '', 'Hey there!', Date.now());
        (await db.prepare('UPDATE reg_codes SET used=1 WHERE phone=?').run(phone));
        return json(res, 200, { token });
      }
      const u = await authUser(req); if (!u) return json(res, 401, { error: 'auth' });
      if (req.method === 'DELETE' && p === '/account') { // wipe-everywhere: remove this user's account, queued messages and uploaded blobs
        for (const [sql, args] of [['DELETE FROM queue WHERE to_phone=?', [u.phone]], ['DELETE FROM queue WHERE from_phone=?', [u.phone]], ['DELETE FROM blobs WHERE owner=?', [u.phone]], ['DELETE FROM users WHERE phone=?', [u.phone]], ['DELETE FROM reg_codes WHERE phone=?', [u.phone]]]) await db.prepare(sql).run(...args);
        for (const w of online.get(u.phone) || []) { try { w.close(); } catch {} } online.delete(u.phone);
        return json(res, 200, { ok: true });
      }
      if (req.method === 'POST' && p === '/contacts/match') { // rate limit: 12 lookups/hour per user (discourages number enumeration)
        globalThis.__rl ??= new Map(); const now = Date.now(); const a = (globalThis.__rl.get(u.phone) || []).filter(t => now - t < 36e5); if (a.length >= 12) return json(res, 429, { error: 'slow down' }); a.push(now); globalThis.__rl.set(u.phone, a); }
      if (req.method === 'POST' && p === '/contacts/match') { // client sends sha256 of E.164 numbers
        const { hashes } = JSON.parse(await body(req)); if (!Array.isArray(hashes) || hashes.length > 5000) return json(res, 400, { error: 'bad' });
        const out = []; for (let i = 0; i < hashes.length; i += 100) { const ch = hashes.slice(i, i + 100).map(String); const rows = await db.prepare('SELECT phone,phone_hash,id_pub,name,about FROM users WHERE phone_hash IN (' + ch.map(() => '?').join(',') + ')').all(...ch); for (const r of rows) if (r.phone !== u.phone) out.push({ phone: r.phone, idPub: r.id_pub, name: r.name, about: r.about }); }
        return json(res, 200, { matches: out });
      }
      if (req.method === 'GET' && p.startsWith('/user/')) {
        const r = (await db.prepare('SELECT phone,id_pub,name,about,photo_blob,privacy FROM users WHERE phone=?').get(decodeURIComponent(p.slice(6))));
        if (!r) return json(res, 404, { error: 'none' });
        const pv = JSON.parse(r.privacy || '{}');
        return json(res, 200, { phone: r.phone, idPub: r.id_pub, name: r.name, about: pv.about === 'nobody' ? '' : r.about, photoBlob: pv.photo === 'nobody' ? null : r.photo_blob });
      }
      if (req.method === 'PUT' && p === '/profile') {
        const { name, about, photoBlob, privacy } = JSON.parse(await body(req));
        db.prepare('UPDATE users SET name=COALESCE(?,name), about=COALESCE(?,about), photo_blob=COALESCE(?,photo_blob), privacy=COALESCE(?,privacy) WHERE phone=?')
          .run(name ?? null, about ?? null, photoBlob ?? null, privacy ? JSON.stringify(privacy) : null, u.phone);
        return json(res, 200, { ok: true });
      }
      if (req.method === 'POST' && p === '/blob') { // opaque client-encrypted media / voice note
        const buf = await body(req); const id = randomBytes(16).toString('hex');
        (await db.prepare('INSERT INTO blobs(id,owner,wrapped,ts) VALUES(?,?,?,?)').run(id, u.phone, wrap(KEY, buf), Date.now()));
        return json(res, 200, { id });
      }
      if (req.method === 'GET' && p.startsWith('/blob/')) {
        const r = (await db.prepare('SELECT wrapped FROM blobs WHERE id=?').get(p.slice(6))); if (!r) return json(res, 404, { error: 'none' });
        res.writeHead(200, { 'content-type': 'application/octet-stream' }); return res.end(unwrap(KEY, Buffer.from(r.wrapped)));
      }
      json(res, 404, { error: 'not found' });
    } catch (e) { json(res, 400, { error: 'bad request' }); }
  });
  // retention: undelivered messages are kept 30 days, uploaded media/voice 7 days, then deleted
  const purge = async () => { try { await db.prepare('DELETE FROM queue WHERE ts<?').run(Date.now() - 30 * 864e5); await db.prepare('DELETE FROM blobs WHERE ts<?').run(Date.now() - 7 * 864e5); } catch {} };
  purge(); setInterval(purge, 6 * 3600e3).unref();
  const wss = new WebSocketServer({ noServer: true, maxPayload: 25e6 });
  server.on('upgrade', async (req, sock, head) => {
    const u = await authUser(req); if (!u) { sock.destroy(); return; }
    wss.handleUpgrade(req, sock, head, (ws) => {
      if (!online.has(u.phone)) online.set(u.phone, new Set()); online.get(u.phone).add(ws);
      deliver(u.phone);
      ws.on('message', async (raw) => {
        let m; try { m = JSON.parse(raw.toString()); } catch { return; }
        if (m.type === 'send' && phoneOk(m.to) && typeof m.envelope === 'string') {
          const exists = (await db.prepare('SELECT 1 FROM users WHERE phone=?').get(m.to)); if (!exists) return ws.send(JSON.stringify({ type: 'err', ref: m.ref, error: 'no such user' }));
          (await db.prepare('INSERT INTO queue(to_phone,from_phone,wrapped,ts) VALUES(?,?,?,?)').run(m.to, u.phone, wrap(KEY, Buffer.from(m.envelope, 'base64')), Date.now()));
          ws.send(JSON.stringify({ type: 'sent', ref: m.ref })); deliver(m.to);
        } else if (m.type === 'ack') { (await db.prepare('DELETE FROM queue WHERE id=? AND to_phone=?').run(m.id, u.phone)); }
        else if (m.type === 'signal' && phoneOk(m.to)) { // call signalling (WebRTC offer/answer/ICE), E2E-encrypted payload, not stored
          for (const w of online.get(m.to) || []) w.send(JSON.stringify({ type: 'signal', from: u.phone, payload: m.payload }));
        }
      });
      ws.on('close', () => online.get(u.phone)?.delete(ws));
    });
  });
  return { server, db };
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const { server } = await createServer(); server.listen(process.env.PORT || 8080, '0.0.0.0', () => console.log('listening'));
}
