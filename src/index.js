import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdirSync, chmodSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:http';

const MAX_MESSAGE_BYTES = 1024 * 1024;
const now = () => new Date().toISOString();
const digest = (secret) => createHash('sha256').update(secret).digest();
const json = (value) => JSON.stringify(value);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });

function validateAddress(value, field) {
  if (typeof value !== 'string' || value.length > 320 || !/^[^\s<>@]+@[^\s<>@]+$/.test(value)) {
    throw badRequest(`${field} must be a valid email address`);
  }
  return value;
}

function validateMessage(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw badRequest('message must be an object');
  const from = validateAddress(input.from, 'from');
  const to = input.to;
  if (!Array.isArray(to) || to.length < 1 || to.length > 100) throw badRequest('to must contain 1 to 100 addresses');
  to.forEach((address) => validateAddress(address, 'to[]'));
  const subject = input.subject;
  if (typeof subject !== 'string' || subject.length > 998 || /[\r\n]/.test(subject)) throw badRequest('subject is invalid');
  const text = input.text ?? '';
  const html = input.html ?? '';
  if (typeof text !== 'string' || typeof html !== 'string') throw badRequest('text and html must be strings');
  if (!text && !html) throw badRequest('text or html is required');
  const bytes = Buffer.byteLength(JSON.stringify({ from, to, subject, text, html }));
  if (bytes > MAX_MESSAGE_BYTES) throw Object.assign(badRequest('message exceeds 1 MiB'), { statusCode: 413 });
  return { from, to, subject, text, html };
}

export class Postry {
  static async create(options = {}) {
    if (options.mode && options.mode !== 'local') throw new Error('Only local mode is available in this release');
    const dataDir = resolve(options.dataDir ?? './postry-data');
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    try { chmodSync(dataDir, 0o700); } catch { /* platform may not support POSIX modes */ }
    const databasePath = resolve(dataDir, options.databaseFile ?? 'postry.sqlite');
    const db = new DatabaseSync(databasePath, { enableForeignKeyConstraints: true, timeout: 5000 });
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;');
    db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL,
        UNIQUE (tenant_id, id), FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL,
        digest BLOB NOT NULL UNIQUE, created_at TEXT NOT NULL, revoked_at TEXT,
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS mailboxes (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL,
        created_at TEXT NOT NULL, UNIQUE (tenant_id, project_id, address),
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
        to_json TEXT NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, status TEXT NOT NULL,
        idempotency_key TEXT, payload_hash TEXT NOT NULL, created_at TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, id), UNIQUE (tenant_id, project_id, idempotency_key),
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
        status TEXT NOT NULL, created_at TEXT NOT NULL, completed_at TEXT NOT NULL,
        FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
      INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));
    `);
    return new Postry(db, dataDir);
  }

  constructor(db, dataDir) {
    this.db = db;
    this.dataDir = dataDir;
    this.closed = false;
    this.servers = new Set();
  }

  #assertOpen() { if (this.closed) throw new Error('Postry is closed'); }

  createTenant({ id = randomUUID(), name }) {
    this.#assertOpen();
    if (typeof name !== 'string' || !name.trim() || name.length > 200) throw badRequest('name is required and must be at most 200 characters');
    this.db.prepare('INSERT INTO tenants(id,name,created_at) VALUES(?,?,?)').run(id, name.trim(), now());
    return { id, name: name.trim() };
  }

  createProject({ tenantId, id = randomUUID(), name }) {
    this.#assertOpen();
    if (!this.db.prepare('SELECT 1 FROM tenants WHERE id=?').get(tenantId)) throw Object.assign(new Error('tenant not found'), { statusCode: 404 });
    if (typeof name !== 'string' || !name.trim() || name.length > 200) throw badRequest('name is required and must be at most 200 characters');
    this.db.prepare('INSERT INTO projects(id,tenant_id,name,created_at) VALUES(?,?,?,?)').run(id, tenantId, name.trim(), now());
    return { id, tenantId, name: name.trim() };
  }

  createApiKey({ tenantId, projectId, name }) {
    this.#assertOpen();
    if (typeof name !== 'string' || !name.trim() || name.length > 100) throw badRequest('name is required and must be at most 100 characters');
    const secret = `ptry_${randomBytes(32).toString('base64url')}`;
    const id = randomUUID();
    this.db.prepare('INSERT INTO api_keys(id,tenant_id,project_id,name,digest,created_at) VALUES(?,?,?,?,?,?)')
      .run(id, tenantId, projectId, name.trim(), digest(secret), now());
    return { id, tenantId, projectId, name: name.trim(), secret };
  }

  revokeApiKey({ tenantId, projectId, keyId }) {
    this.#assertOpen();
    const result = this.db.prepare('UPDATE api_keys SET revoked_at=? WHERE id=? AND tenant_id=? AND project_id=? AND revoked_at IS NULL')
      .run(now(), keyId, tenantId, projectId);
    return result.changes === 1;
  }

  #authenticate(secret) {
    if (typeof secret !== 'string' || secret.length < 20 || secret.length > 256) return null;
    const candidate = digest(secret);
    const rows = this.db.prepare('SELECT tenant_id, project_id, digest FROM api_keys WHERE revoked_at IS NULL').all();
    for (const row of rows) {
      if (row.digest.length === candidate.length && timingSafeEqual(row.digest, candidate)) return row;
    }
    return null;
  }

  createMailbox({ tenantId, projectId, address, apiKey }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner || owner.tenant_id !== tenantId || owner.project_id !== projectId) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    address = validateAddress(address, 'address').toLowerCase();
    const id = randomUUID();
    this.db.prepare('INSERT INTO mailboxes(id,tenant_id,project_id,address,created_at) VALUES(?,?,?,?,?)').run(id, tenantId, projectId, address, now());
    return { id, tenantId, projectId, address };
  }

  send(input) {
    this.#assertOpen();
    const owner = this.#authenticate(input?.apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const message = validateMessage(input);
    const idempotencyKey = input.idempotencyKey ?? null;
    if (idempotencyKey !== null && (typeof idempotencyKey !== 'string' || !idempotencyKey || idempotencyKey.length > 200 || /[\r\n]/.test(idempotencyKey))) {
      throw badRequest('idempotencyKey is invalid');
    }
    const payloadHash = createHash('sha256').update(json(message)).digest('hex');
    const id = randomUUID();
    const createdAt = now();
    const transaction = this.db.prepare('INSERT INTO messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)');
    const addJob = this.db.prepare('INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,completed_at) VALUES(?,?,?,?,?,?,?)');
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = idempotencyKey && this.db.prepare('SELECT id,payload_hash,status FROM messages WHERE tenant_id=? AND project_id=? AND idempotency_key=?')
        .get(owner.tenant_id, owner.project_id, idempotencyKey);
      if (existing) {
        if (existing.payload_hash !== payloadHash) throw Object.assign(new Error('idempotency key was already used with a different payload'), { statusCode: 409 });
        this.db.exec('COMMIT');
        return { id: existing.id, status: existing.status, duplicate: true };
      }
      transaction.run(id, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject, message.text, message.html,
        'captured_local', idempotencyKey, payloadHash, createdAt);
      addJob.run(randomUUID(), owner.tenant_id, owner.project_id, id, 'completed_local_capture', createdAt, createdAt);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return { id, status: 'captured_local', duplicate: false };
  }

  listMessages({ apiKey, limit = 50 } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,status,created_at AS createdAt FROM messages WHERE tenant_id=? AND project_id=? ORDER BY created_at DESC LIMIT ?')
      .all(owner.tenant_id, owner.project_id, limit).map((row) => ({ ...row, to: JSON.parse(row.to) }));
  }

  listen({ host = '127.0.0.1', port = 0 } = {}) {
    this.#assertOpen();
    if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('HTTP API can only bind to loopback in this release');
    const server = createServer(async (req, res) => {
      const requestId = randomUUID();
      const sendJson = (status, body) => {
        res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'x-request-id': requestId, 'cache-control': 'no-store' });
        res.end(JSON.stringify(body));
      };
      if (req.method === 'GET' && req.url === '/api/v1/health') return sendJson(200, { status: 'ok', mode: 'local' });
      if (req.method === 'POST' && req.url === '/api/v1/messages') {
        try {
          const chunks = [];
          let size = 0;
          for await (const chunk of req) {
            size += chunk.length;
            if (size > MAX_MESSAGE_BYTES + 8192) return sendJson(413, { error: { code: 'payload_too_large', message: 'request exceeds limit' }, requestId });
            chunks.push(chunk);
          }
          const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const result = this.send({ ...input, apiKey, idempotencyKey: req.headers['idempotency-key'] ?? input.idempotencyKey });
          return sendJson(result.duplicate ? 200 : 202, result);
        } catch (error) {
          const status = error.statusCode ?? (error instanceof SyntaxError ? 400 : 500);
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/messages')) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const url = new URL(req.url, 'http://127.0.0.1');
          return sendJson(200, { data: this.listMessages({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) });
        } catch (error) {
          const status = error.statusCode ?? 500;
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      sendJson(404, { error: { code: 'not_found', message: 'route not found' }, requestId });
    });
    this.servers.add(server);
    return new Promise((resolveListen, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.removeListener('error', reject);
        resolveListen({
          host,
          port: server.address().port,
          close: () => new Promise((resolveClose, rejectClose) => {
            if (!server.listening) return resolveClose();
            server.close((error) => {
              this.servers.delete(server);
              if (error) rejectClose(error);
              else resolveClose();
            });
          }),
        });
      });
    });
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await Promise.all([...this.servers].map((server) => new Promise((resolveClose) => server.close(() => resolveClose()))));
    this.servers.clear();
    this.db.close();
  }
}
