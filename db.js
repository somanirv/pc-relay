// Async storage adapter. SQLite (dev/tests) or Postgres (free hosted, e.g. Neon) via DB_URL.
const PK = { allowed: 'phone', reg_codes: 'phone', users: 'phone', blobs: 'id' };
const SQLITE_SCHEMA = `
CREATE TABLE IF NOT EXISTS allowed(phone TEXT PRIMARY KEY, email TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reg_codes(phone TEXT PRIMARY KEY, code_hash TEXT NOT NULL, used INTEGER DEFAULT 0, exp BIGINT, tries INTEGER DEFAULT 0, sent_at TEXT);
CREATE TABLE IF NOT EXISTS users(phone TEXT PRIMARY KEY, phone_hash TEXT UNIQUE, id_pub TEXT NOT NULL, token_hash TEXT NOT NULL, name TEXT, about TEXT, photo_blob TEXT, privacy TEXT DEFAULT '{}', created BIGINT);
CREATE TABLE IF NOT EXISTS queue(id INTEGER PRIMARY KEY AUTOINCREMENT, to_phone TEXT, from_phone TEXT, wrapped BLOB, ts BIGINT);
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, owner TEXT, wrapped BLOB, ts BIGINT);
CREATE INDEX IF NOT EXISTS q_to ON queue(to_phone);`;
const PG_SCHEMA = SQLITE_SCHEMA.replace('INTEGER PRIMARY KEY AUTOINCREMENT', 'BIGSERIAL PRIMARY KEY').replaceAll('BLOB', 'BYTEA');

export async function openDb({ url, path }) {
  if (url) {
    const { default: pg } = await import('pg');
    const pool = new pg.Pool({ connectionString: url, ssl: { rejectUnauthorized: false }, max: 4 });
    for (const s of PG_SCHEMA.split(';').map(x => x.trim()).filter(Boolean)) await pool.query(s);
    const conv = (sql) => {
      let n = 0; let q = sql.replace(/\?/g, () => `$${++n}`);
      const m = q.match(/^INSERT OR REPLACE INTO (\w+)\(([^)]*)\)/);
      if (m) { const cols = m[2].split(',').map(c => c.trim()); const pk = PK[m[1]];
        q = q.replace('INSERT OR REPLACE INTO', 'INSERT INTO') + ` ON CONFLICT (${pk}) DO UPDATE SET ` + cols.filter(c => c !== pk).map(c => `${c}=EXCLUDED.${c}`).join(',');
      }
      return q;
    };
    return { prepare: (sql) => { const q = conv(sql); const norm = (r) => r && Object.fromEntries(Object.entries(r).map(([k, v]) => [k, typeof v === 'string' && /^\d+$/.test(v) && ['ts', 'exp', 'created', 'id', 'tries', 'used'].includes(k) ? Number(v) : v]));
      return { get: async (...a) => norm((await pool.query(q, a)).rows[0]), all: async (...a) => (await pool.query(q, a)).rows.map(norm), run: async (...a) => { await pool.query(q, a); } }; } };
  }
  const { DatabaseSync } = await import('node:sqlite'); const db = new DatabaseSync(path); db.exec(SQLITE_SCHEMA);
  return { prepare: (sql) => { const s = db.prepare(sql); return { get: async (...a) => s.get(...a), all: async (...a) => s.all(...a), run: async (...a) => { s.run(...a); } }; } };
}
