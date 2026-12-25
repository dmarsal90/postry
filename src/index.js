import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdirSync, chmodSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:http';
import { SMTPServer } from 'smtp-server';
import { simpleParser } from 'mailparser';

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
      CREATE UNIQUE INDEX IF NOT EXISTS mailboxes_scope_id ON mailboxes(tenant_id, project_id, id);
      CREATE INDEX IF NOT EXISTS mailboxes_address_lookup ON mailboxes(lower(address));
      CREATE TABLE IF NOT EXISTS messages (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
        to_json TEXT NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, status TEXT NOT NULL,
        idempotency_key TEXT, payload_hash TEXT NOT NULL, created_at TEXT NOT NULL,
        UNIQUE (tenant_id, project_id, id), UNIQUE (tenant_id, project_id, idempotency_key),
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
        status TEXT NOT NULL, created_at TEXT NOT NULL, available_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        lease_owner TEXT, lease_expires_at TEXT, last_error_code TEXT, completed_at TEXT,
        FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS local_captures (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
        to_json TEXT NOT NULL, created_at TEXT NOT NULL, UNIQUE (tenant_id, project_id, message_id),
        FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS inbound_messages (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL,
        envelope_from TEXT, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, raw_mime BLOB NOT NULL, created_at TEXT NOT NULL,
        FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
      INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));
    `);
    const jobColumns = db.prepare('PRAGMA table_info(jobs)').all();
    if (!jobColumns.some((column) => column.name === 'attempts')) {
      db.exec(`BEGIN IMMEDIATE;
        ALTER TABLE jobs RENAME TO jobs_legacy;
        CREATE TABLE jobs (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL,
          status TEXT NOT NULL, created_at TEXT NOT NULL, available_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          lease_owner TEXT, lease_expires_at TEXT, last_error_code TEXT, completed_at TEXT,
          FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
        INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,completed_at)
          SELECT id,tenant_id,project_id,message_id,status,created_at,created_at,completed_at FROM jobs_legacy;
        DROP TABLE jobs_legacy;
        COMMIT;`);
    }
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    return new Postry(db, dataDir, { maxPendingJobs: options.queue?.maxPendingJobs ?? 1000 });
  }

  constructor(db, dataDir, { maxPendingJobs }) {
    if (!Number.isInteger(maxPendingJobs) || maxPendingJobs < 1 || maxPendingJobs > 100_000) throw new RangeError('queue.maxPendingJobs must be an integer from 1 to 100000');
    this.db = db;
    this.dataDir = dataDir;
    this.maxPendingJobs = maxPendingJobs;
    this.closed = false;
    this.listeners = new Set();
    this.workers = new Set();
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
    if (!owner || (tenantId && owner.tenant_id !== tenantId) || (projectId && owner.project_id !== projectId)) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    address = validateAddress(address, 'address').toLowerCase();
    const id = randomUUID();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      if (this.db.prepare('SELECT 1 FROM mailboxes WHERE lower(address)=? LIMIT 1').get(address)) {
        throw Object.assign(new Error('mailbox address is already registered'), { statusCode: 409 });
      }
      this.db.prepare('INSERT INTO mailboxes(id,tenant_id,project_id,address,created_at) VALUES(?,?,?,?,?)').run(id, owner.tenant_id, owner.project_id, address, now());
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      if (error.statusCode) throw error;
      if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) {
        throw Object.assign(new Error('mailbox address is already registered'), { statusCode: 409 });
      }
      throw error;
    }
    return { id, tenantId: owner.tenant_id, projectId: owner.project_id, address };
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
    const addJob = this.db.prepare('INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,attempts,completed_at) VALUES(?,?,?,?,?,?,?,?,?)');
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const existing = idempotencyKey && this.db.prepare('SELECT id,payload_hash,status FROM messages WHERE tenant_id=? AND project_id=? AND idempotency_key=?')
        .get(owner.tenant_id, owner.project_id, idempotencyKey);
      if (existing) {
        if (existing.payload_hash !== payloadHash) throw Object.assign(new Error('idempotency key was already used with a different payload'), { statusCode: 409 });
        this.db.exec('COMMIT');
        return { id: existing.id, status: existing.status, duplicate: true };
      }
      const pending = this.db.prepare("SELECT count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? AND status IN ('queued','processing')")
        .get(owner.tenant_id, owner.project_id).count;
      if (pending >= this.maxPendingJobs) throw Object.assign(new Error('local queue is full'), { statusCode: 503 });
      transaction.run(id, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject, message.text, message.html,
        'queued', idempotencyKey, payloadHash, createdAt);
      addJob.run(randomUUID(), owner.tenant_id, owner.project_id, id, 'queued', createdAt, createdAt, 0, null);
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
    return { id, status: 'queued', duplicate: false };
  }

  claimJob({ workerId = randomUUID(), leaseMs = 30_000 } = {}) {
    this.#assertOpen();
    if (typeof workerId !== 'string' || !workerId || workerId.length > 200) throw badRequest('workerId is invalid');
    if (!Number.isInteger(leaseMs) || leaseMs < 100 || leaseMs > 300_000) throw badRequest('leaseMs must be from 100 to 300000');
    const current = now();
    const expiresAt = new Date(Date.now() + leaseMs).toISOString();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const job = this.db.prepare(`SELECT j.id,j.tenant_id,j.project_id,j.message_id,j.attempts,m.from_address,m.to_json,m.subject,m.text_body,m.html_body
        FROM jobs j JOIN messages m ON m.id=j.message_id AND m.tenant_id=j.tenant_id AND m.project_id=j.project_id
        WHERE (j.status='queued' AND j.available_at<=?) OR (j.status='processing' AND j.lease_expires_at<=?)
        ORDER BY j.created_at,j.id LIMIT 1`).get(current, current);
      if (!job) {
        this.db.exec('COMMIT');
        return null;
      }
      const result = this.db.prepare(`UPDATE jobs SET status='processing',lease_owner=?,lease_expires_at=?,attempts=attempts+1
        WHERE id=? AND ((status='queued' AND available_at<=?) OR (status='processing' AND lease_expires_at<=?))`)
        .run(workerId, expiresAt, job.id, current, current);
      if (result.changes !== 1) throw new Error('job lease could not be acquired');
      this.db.exec('COMMIT');
      return {
        id: job.id,
        tenantId: job.tenant_id,
        projectId: job.project_id,
        messageId: job.message_id,
        attempts: job.attempts + 1,
        message: { from: job.from_address, to: JSON.parse(job.to_json), subject: job.subject, text: job.text_body, html: job.html_body },
        workerId,
        leaseExpiresAt: expiresAt,
      };
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  completeJob({ jobId, workerId }) {
    this.#assertOpen();
    const current = now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const job = this.db.prepare(`SELECT jobs.id AS job_id,jobs.tenant_id,jobs.project_id,jobs.message_id,messages.to_json FROM jobs
        JOIN messages ON messages.id=jobs.message_id AND messages.tenant_id=jobs.tenant_id AND messages.project_id=jobs.project_id
        WHERE jobs.id=? AND jobs.status='processing' AND jobs.lease_owner=? AND jobs.lease_expires_at>?`).get(jobId, workerId, current);
      if (!job) {
        this.db.exec('ROLLBACK');
        return false;
      }
      this.db.prepare('INSERT OR IGNORE INTO local_captures(id,tenant_id,project_id,message_id,to_json,created_at) VALUES(?,?,?,?,?,?)')
        .run(randomUUID(), job.tenant_id, job.project_id, job.message_id, job.to_json, current);
      this.db.prepare("UPDATE messages SET status='captured_local' WHERE id=? AND tenant_id=? AND project_id=?")
        .run(job.message_id, job.tenant_id, job.project_id);
      const completed = this.db.prepare("UPDATE jobs SET status='completed_local_capture',completed_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=NULL WHERE id=? AND lease_owner=?")
        .run(current, job.job_id, workerId);
      if (completed.changes !== 1) throw new Error('job lease was lost during completion');
      this.db.exec('COMMIT');
      return true;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  failJob({ jobId, workerId, errorCode = 'local_capture_failed', retryDelayMs = 1000, maxAttempts = 5 }) {
    this.#assertOpen();
    if (!/^[a-z0-9_]{1,50}$/.test(errorCode)) throw badRequest('errorCode is invalid');
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000) throw badRequest('retryDelayMs is invalid');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) throw badRequest('maxAttempts is invalid');
    const current = now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const job = this.db.prepare("SELECT tenant_id,project_id,message_id,attempts FROM jobs WHERE id=? AND status='processing' AND lease_owner=? AND lease_expires_at>?")
        .get(jobId, workerId, current);
      if (!job) {
        this.db.exec('ROLLBACK');
        return false;
      }
      const failed = job.attempts >= maxAttempts;
      const nextStatus = failed ? 'failed' : 'queued';
      const nextAvailable = new Date(Date.now() + retryDelayMs).toISOString();
      this.db.prepare('UPDATE jobs SET status=?,available_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=?,completed_at=? WHERE id=? AND lease_owner=?')
        .run(nextStatus, nextAvailable, errorCode, failed ? current : null, jobId, workerId);
      this.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
        .run(nextStatus, job.message_id, job.tenant_id, job.project_id);
      this.db.exec('COMMIT');
      return true;
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  processNext(options = {}) {
    const job = this.claimJob(options);
    if (!job) return null;
    try {
      const completed = this.completeJob({ jobId: job.id, workerId: job.workerId });
      return { id: job.messageId, status: completed ? 'captured_local' : 'lease_lost' };
    } catch (error) {
      this.failJob({ jobId: job.id, workerId: job.workerId, errorCode: 'local_capture_failed' });
      throw error;
    }
  }

  startWorker({ workerId = randomUUID(), pollIntervalMs = 250, leaseMs = 30_000, onError = () => {} } = {}) {
    this.#assertOpen();
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10 || pollIntervalMs > 60_000) throw badRequest('pollIntervalMs is invalid');
    let stopped = false;
    let timer;
    const worker = { close: () => {
      stopped = true;
      clearTimeout(timer);
      this.workers.delete(worker);
    } };
    const tick = () => {
      if (stopped || this.closed) return;
      try { this.processNext({ workerId, leaseMs }); } catch (error) {
        try { onError({ code: /^[A-Z0-9_]{1,50}$/.test(error.code ?? '') ? error.code : 'worker_error' }); } catch { /* observers must not crash the worker */ }
      }
      if (!stopped && !this.closed) timer = setTimeout(tick, pollIntervalMs);
    };
    this.workers.add(worker);
    tick();
    return worker;
  }

  queueStats({ apiKey } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    return Object.fromEntries(this.db.prepare('SELECT status,count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? GROUP BY status')
      .all(owner.tenant_id, owner.project_id).map((row) => [row.status, row.count]));
  }

  listMailboxMessages({ apiKey, mailboxId, limit = 50 } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    const mailbox = this.db.prepare('SELECT id FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id);
    if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
    return this.db.prepare('SELECT id,envelope_from AS "from",subject,text_body AS text,html_body AS html,created_at AS createdAt FROM inbound_messages WHERE mailbox_id=? AND tenant_id=? AND project_id=? ORDER BY created_at DESC LIMIT ?')
      .all(mailboxId, owner.tenant_id, owner.project_id, limit);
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
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/queue')) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          return sendJson(200, { data: this.queueStats({ apiKey }) });
        } catch (error) {
          const status = error.statusCode ?? 500;
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      const mailboxRoute = req.url?.match(/^\/api\/v1\/mailboxes\/([^/]+)\/messages(?:\?(.*))?$/);
      if (req.method === 'GET' && mailboxRoute) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const url = new URL(req.url, 'http://127.0.0.1');
          return sendJson(200, { data: this.listMailboxMessages({ apiKey, mailboxId: decodeURIComponent(mailboxRoute[1]), limit: Number(url.searchParams.get('limit') ?? 50) }) });
        } catch (error) {
          const status = error.statusCode ?? 500;
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      if (req.method === 'POST' && req.url === '/api/v1/mailboxes') {
        try {
          const chunks = [];
          let size = 0;
          for await (const chunk of req) {
            size += chunk.length;
            if (size > 8192) return sendJson(413, { error: { code: 'payload_too_large', message: 'request exceeds limit' }, requestId });
            chunks.push(chunk);
          }
          const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          return sendJson(201, this.createMailbox({ address: input?.address, apiKey }));
        } catch (error) {
          const status = error.statusCode ?? (error instanceof SyntaxError ? 400 : 500);
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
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
      if (req.method === 'GET' && /^\/api\/v1\/messages(?:\?|$)/.test(req.url ?? '')) {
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
    return new Promise((resolveListen, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => {
        server.removeListener('error', reject);
        let closed = false;
        const close = () => new Promise((resolveClose, rejectClose) => {
          if (closed || !server.listening) {
            closed = true;
            this.listeners.delete(close);
            return resolveClose();
          }
          server.close((error) => {
            closed = true;
            this.listeners.delete(close);
            if (error) rejectClose(error);
            else resolveClose();
          });
        });
        this.listeners.add(close);
        resolveListen({
          host,
          port: server.address().port,
          close,
        });
      });
    });
  }

  listenSmtp({ host = '127.0.0.1', port = 0, maxMessageBytes = MAX_MESSAGE_BYTES, onError = () => {} } = {}) {
    this.#assertOpen();
    if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('SMTP test receiver can only bind to loopback in this release');
    if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024 || maxMessageBytes > 10 * 1024 * 1024) throw badRequest('maxMessageBytes must be from 1024 to 10485760');
    const smtp = new SMTPServer({
      name: 'localhost',
      secure: false,
      authOptional: true,
      disabledCommands: ['AUTH'],
      hideSTARTTLS: true,
      size: maxMessageBytes,
      maxClients: 20,
      disableReverseLookup: true,
      logger: false,
      onConnect: (session, callback) => {
        if (!['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(session.remoteAddress)) {
          return callback(Object.assign(new Error('local receiver only'), { responseCode: 554 }));
        }
        callback();
      },
      onRcptTo: (address, _session, callback) => {
        try {
          const mailboxes = this.db.prepare('SELECT id FROM mailboxes WHERE lower(address)=? LIMIT 2').all(address.address.toLowerCase());
          if (mailboxes.length !== 1) return callback(Object.assign(new Error('recipient not accepted'), { responseCode: 550 }));
          callback();
        } catch {
          callback(Object.assign(new Error('temporary storage error'), { responseCode: 451 }));
        }
      },
      onData: (stream, session, callback) => {
        const chunks = [];
        let size = 0;
        let oversized = false;
        let callbackUsed = false;
        const finish = (...args) => {
          if (callbackUsed) return;
          callbackUsed = true;
          callback(...args);
        };
        stream.on('data', (chunk) => {
          size += chunk.length;
          if (size > maxMessageBytes) {
            oversized = true;
            chunks.length = 0;
          } else if (!oversized) chunks.push(chunk);
        });
        stream.once('error', () => finish(Object.assign(new Error('message stream failed'), { responseCode: 451 })));
        stream.once('end', () => {
          if (callbackUsed) return;
          if (oversized || stream.sizeExceeded) return finish(Object.assign(new Error('message too large'), { responseCode: 552 }));
          const raw = Buffer.concat(chunks);
          void simpleParser(raw).then((parsed) => {
            const recipients = session.envelope.rcptTo.map((recipient) => recipient.address.toLowerCase());
            this.db.exec('BEGIN IMMEDIATE');
            try {
              const store = this.db.prepare(`INSERT INTO inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,raw_mime,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)`);
              for (const recipient of recipients) {
                const mailbox = this.db.prepare('SELECT id,tenant_id,project_id FROM mailboxes WHERE lower(address)=?').get(recipient);
                if (!mailbox) throw Object.assign(new Error('recipient no longer exists'), { responseCode: 451 });
                store.run(randomUUID(), mailbox.tenant_id, mailbox.project_id, mailbox.id, session.envelope.mailFrom?.address ?? null,
                  parsed.subject ?? '', parsed.text ?? '', typeof parsed.html === 'string' ? parsed.html : '', raw, now());
              }
              this.db.exec('COMMIT');
              finish(null, 'Message stored locally');
            } catch (error) {
              this.db.exec('ROLLBACK');
              finish(Object.assign(new Error(error.responseCode ? error.message : 'temporary storage error'), { responseCode: error.responseCode ?? 451 }));
            }
          }).catch(() => finish(Object.assign(new Error('message parsing failed'), { responseCode: 554 })));
        });
      },
    });
    smtp.on('error', (error) => {
      try { onError({ code: /^[A-Z0-9_]{1,50}$/.test(error.code ?? '') ? error.code : 'smtp_server_error' }); } catch { /* observers must not crash the listener */ }
    });
    return new Promise((resolveListen, reject) => {
      const onStartupError = (error) => reject(error);
      smtp.once('error', onStartupError);
      smtp.listen(port, host, () => {
        smtp.removeListener('error', onStartupError);
        let closed = false;
        const close = () => new Promise((resolveClose, rejectClose) => {
          if (closed) return resolveClose();
          closed = true;
          smtp.close((error) => {
            this.listeners.delete(close);
            if (error) rejectClose(error);
            else resolveClose();
          });
        });
        this.listeners.add(close);
        resolveListen({ host, port: smtp.server.address().port, close });
      });
    });
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    for (const worker of [...this.workers]) worker.close();
    await Promise.all([...this.listeners].map((listenerClose) => listenerClose()));
    this.listeners.clear();
    this.db.close();
  }
}
