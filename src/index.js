import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, copyFileSync, createReadStream, existsSync, mkdirSync, statSync, constants } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:http';
import { SMTPServer } from 'smtp-server';
import { simpleParser } from 'mailparser';
import { sendDirectSmtp, sendSmtp } from './smtp-transport.js';
import { createMimeMessage } from './mime.js';
import { evaluateDmarc, evaluateSpf } from './domain-auth.js';
import { verifyDkim } from './dkim.js';
import { parseDeliveryStatusReport } from './dsn.js';
import { readFileSync } from 'node:fs';

const MAX_MESSAGE_BYTES = 1024 * 1024;
const DASHBOARD_FILES = new Map([
  ['/dashboard', ['../dashboard/index.html', 'text/html; charset=utf-8']],
  ['/dashboard.js', ['../dashboard/dashboard.js', 'text/javascript; charset=utf-8']],
  ['/dashboard.css', ['../dashboard/dashboard.css', 'text/css; charset=utf-8']],
]);
const now = () => new Date().toISOString();
const digest = (secret) => createHash('sha256').update(secret).digest();
const json = (value) => JSON.stringify(value);
const badRequest = (message) => Object.assign(new Error(message), { statusCode: 400 });

async function fileSha256(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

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
        status TEXT NOT NULL DEFAULT 'accepted', auth_results_json TEXT NOT NULL DEFAULT '{}',
        FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS delivery_recipients (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT NOT NULL, recipient TEXT NOT NULL,
        status TEXT NOT NULL, response_code INTEGER, attempts INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, project_id, message_id, recipient),
        FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS delivery_events (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id TEXT,
        event_type TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
        available_at TEXT NOT NULL, created_at TEXT NOT NULL, delivered_at TEXT,
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS dsn_reports (report_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
        message_id TEXT NOT NULL, recipient TEXT NOT NULL, action TEXT NOT NULL, created_at TEXT NOT NULL,
        FOREIGN KEY (tenant_id, project_id, message_id) REFERENCES messages(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS drafts (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
        to_json TEXT NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS mailbox_aliases (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL,
        address TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
        FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS templates (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL,
        subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        UNIQUE(tenant_id, project_id, name), FOREIGN KEY (tenant_id, project_id) REFERENCES projects(tenant_id, id) ON DELETE CASCADE);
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
    const inboundColumns = db.prepare('PRAGMA table_info(inbound_messages)').all();
    if (!inboundColumns.some((column) => column.name === 'status')) db.exec("ALTER TABLE inbound_messages ADD COLUMN status TEXT NOT NULL DEFAULT 'accepted'");
    if (!inboundColumns.some((column) => column.name === 'auth_results_json')) db.exec("ALTER TABLE inbound_messages ADD COLUMN auth_results_json TEXT NOT NULL DEFAULT '{}'");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    const inboundV5Columns = db.prepare('PRAGMA table_info(inbound_messages)').all();
    if (!inboundV5Columns.some((column) => column.name === 'message_id_header')) db.exec('ALTER TABLE inbound_messages ADD COLUMN message_id_header TEXT');
    if (!inboundV5Columns.some((column) => column.name === 'in_reply_to')) db.exec('ALTER TABLE inbound_messages ADD COLUMN in_reply_to TEXT');
    if (!inboundV5Columns.some((column) => column.name === 'references_json')) db.exec("ALTER TABLE inbound_messages ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]'");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    return new Postry(db, dataDir, databasePath, { maxPendingJobs: options.queue?.maxPendingJobs ?? 1000, smtpTransport: options.smtpTransport ?? null,
      webhook: options.webhook ?? null, allowPublicSmtp: options.allowPublicSmtp === true });
  }

  static async restore({ backupPath, dataDir, ...options } = {}) {
    if (typeof backupPath !== 'string' || !backupPath || typeof dataDir !== 'string' || !dataDir) throw new TypeError('backupPath and dataDir are required');
    const source = resolve(backupPath);
    const targetDir = resolve(dataDir);
    const target = resolve(targetDir, options.databaseFile ?? 'postry.sqlite');
    if (!existsSync(source)) throw Object.assign(new Error('backup file not found'), { code: 'ENOENT' });
    const backupDb = new DatabaseSync(source, { readOnly: true });
    try {
      const integrity = backupDb.prepare('PRAGMA integrity_check').all();
      if (integrity.length !== 1 || integrity[0].integrity_check !== 'ok') throw new Error('backup integrity check failed');
    } finally { backupDb.close(); }
    mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    try { chmodSync(targetDir, 0o700); } catch { /* platform may not support POSIX modes */ }
    copyFileSync(source, target, constants.COPYFILE_EXCL);
    try { chmodSync(target, 0o600); } catch { /* platform may not support POSIX modes */ }
    return Postry.create({ ...options, dataDir: targetDir, databaseFile: options.databaseFile ?? 'postry.sqlite' });
  }

  constructor(db, dataDir, databasePath, { maxPendingJobs, smtpTransport, webhook, allowPublicSmtp }) {
    if (!Number.isInteger(maxPendingJobs) || maxPendingJobs < 1 || maxPendingJobs > 100_000) throw new RangeError('queue.maxPendingJobs must be an integer from 1 to 100000');
    this.db = db;
    this.dataDir = dataDir;
    this.databasePath = databasePath;
    this.maxPendingJobs = maxPendingJobs;
    if (smtpTransport !== null && (!smtpTransport || (!smtpTransport.direct && typeof smtpTransport.host !== 'string'))) throw new TypeError('smtpTransport.host is required unless direct MX delivery is enabled');
    this.smtpTransport = smtpTransport;
    if (webhook !== null) {
      let url;
      try { url = new URL(webhook?.url); } catch { throw new TypeError('webhook.url is invalid'); }
      if (url.protocol !== 'http:' || !['127.0.0.1', '::1', 'localhost'].includes(url.hostname) || typeof webhook.secret !== 'string' || webhook.secret.length < 16 ||
          typeof webhook.tenantId !== 'string' || typeof webhook.projectId !== 'string') {
        throw new TypeError('local webhook requires an http loopback URL and a secret of at least 16 characters');
      }
    }
    this.webhook = webhook;
    this.dispatchingEvents = false;
    this.allowPublicSmtp = allowPublicSmtp;
    this.closed = false;
    this.listeners = new Set();
    this.workers = new Set();
  }

  #assertOpen() { if (this.closed) throw new Error('Postry is closed'); }

  #recordEvent({ tenantId, projectId, messageId = null, type, data }) {
    const createdAt = now();
    const id = randomUUID();
    const payload = { id, type, createdAt, data };
    this.db.prepare(`INSERT INTO delivery_events(id,tenant_id,project_id,message_id,event_type,payload_json,status,attempts,available_at,created_at)
      VALUES(?,?,?,?,?,?,'queued',0,?,?)`).run(id, tenantId, projectId, messageId, type, JSON.stringify(payload), createdAt, createdAt);
    return id;
  }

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

  listMailboxes({ apiKey, limit = 50 } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare('SELECT id,tenant_id AS tenantId,project_id AS projectId,address,created_at AS createdAt FROM mailboxes WHERE tenant_id=? AND project_id=? ORDER BY created_at DESC LIMIT ?')
      .all(owner.tenant_id, owner.project_id, limit);
  }

  createAlias({ apiKey, mailboxId, address }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    address = validateAddress(address, 'address').toLowerCase();
    const mailbox = this.db.prepare('SELECT id FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id);
    if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
    if (this.db.prepare('SELECT 1 FROM mailboxes WHERE lower(address)=? UNION SELECT 1 FROM mailbox_aliases WHERE lower(address)=?').get(address, address)) {
      throw Object.assign(new Error('address is already registered'), { statusCode: 409 });
    }
    const alias = { id: randomUUID(), tenantId: owner.tenant_id, projectId: owner.project_id, mailboxId, address };
    this.db.prepare('INSERT INTO mailbox_aliases(id,tenant_id,project_id,mailbox_id,address,created_at) VALUES(?,?,?,?,?,?)')
      .run(alias.id, alias.tenantId, alias.projectId, alias.mailboxId, alias.address, now());
    return alias;
  }

  saveDraft(input) {
    this.#assertOpen();
    const { apiKey, from, to = [], subject = '', text = '', html = '' } = input ?? {};
    const id = input?.id ?? randomUUID();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    validateAddress(from, 'from');
    if (!Array.isArray(to) || to.length > 100) throw badRequest('to must be an array of at most 100 addresses');
    to.forEach((address) => validateAddress(address, 'to[]'));
    if (typeof subject !== 'string' || subject.length > 998 || /[\r\n]/.test(subject) || typeof text !== 'string' || typeof html !== 'string') throw badRequest('draft fields are invalid');
    if (Buffer.byteLength(JSON.stringify({ from, to, subject, text, html })) > MAX_MESSAGE_BYTES) throw Object.assign(badRequest('draft exceeds 1 MiB'), { statusCode: 413 });
    const existing = this.db.prepare('SELECT id FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').get(id, owner.tenant_id, owner.project_id);
    if (!existing && input?.id) throw Object.assign(new Error('draft not found'), { statusCode: 404 });
    const timestamp = now();
    if (existing) {
      this.db.prepare('UPDATE drafts SET from_address=?,to_json=?,subject=?,text_body=?,html_body=?,updated_at=? WHERE id=? AND tenant_id=? AND project_id=?')
        .run(from, json(to), subject, text, html, timestamp, id, owner.tenant_id, owner.project_id);
    } else {
      this.db.prepare('INSERT INTO drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
        .run(id, owner.tenant_id, owner.project_id, from, json(to), subject, text, html, timestamp, timestamp);
    }
    return this.getDraft({ apiKey, id });
  }

  listDrafts({ apiKey, limit = 50 } = {}) {
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM drafts WHERE tenant_id=? AND project_id=? ORDER BY updated_at DESC LIMIT ?')
      .all(owner.tenant_id, owner.project_id, limit).map((row) => ({ ...row, to: JSON.parse(row.to) }));
  }

  getDraft({ apiKey, id }) {
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const row = this.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM drafts WHERE id=? AND tenant_id=? AND project_id=?')
      .get(id, owner.tenant_id, owner.project_id);
    if (!row) throw Object.assign(new Error('draft not found'), { statusCode: 404 });
    return { ...row, to: JSON.parse(row.to) };
  }

  sendDraft({ apiKey, id, idempotencyKey }) {
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const draft = this.getDraft({ apiKey, id });
    if (!draft.to.length || (!draft.text && !draft.html)) throw badRequest('draft requires recipients and a message body before sending');
    const result = this.send({ apiKey, from: draft.from, to: draft.to, subject: draft.subject, text: draft.text, html: draft.html, idempotencyKey });
    this.db.prepare('DELETE FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').run(id, owner.tenant_id, owner.project_id);
    return result;
  }

  saveTemplate({ apiKey, name, subject, text = '', html = '' }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (typeof name !== 'string' || !name.trim() || name.length > 100 || typeof subject !== 'string' || subject.length > 998 || /[\r\n]/.test(subject) || typeof text !== 'string' || typeof html !== 'string' || (!text && !html)) throw badRequest('template fields are invalid');
    const timestamp = now();
    this.db.prepare(`INSERT INTO templates(id,tenant_id,project_id,name,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)
      ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,text_body=excluded.text_body,html_body=excluded.html_body,updated_at=excluded.updated_at`)
      .run(randomUUID(), owner.tenant_id, owner.project_id, name.trim(), subject, text, html, timestamp, timestamp);
    return this.db.prepare('SELECT id,name,subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
      .get(owner.tenant_id, owner.project_id, name.trim());
  }

  renderTemplate({ apiKey, name, variables = {} }) {
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!variables || typeof variables !== 'object' || Array.isArray(variables)) throw badRequest('variables must be an object');
    const template = this.db.prepare('SELECT subject,text_body AS text,html_body AS html FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
      .get(owner.tenant_id, owner.project_id, name);
    if (!template) throw Object.assign(new Error('template not found'), { statusCode: 404 });
    const interpolate = (value, escape) => value.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_, key) => {
      const raw = key.split('.').reduce((object, part) => object?.[part], variables);
      const text = raw == null ? '' : String(raw);
      return escape ? text.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char])) : text;
    });
    const subject = interpolate(template.subject, false);
    if (/[\r\n]/.test(subject) || subject.length > 998) throw badRequest('rendered template subject is invalid');
    return { subject, text: interpolate(template.text, false), html: interpolate(template.html, true) };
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

  completeJob({ jobId, workerId, deliveryStatus = 'captured_local' }) {
    this.#assertOpen();
    if (!['captured_local', 'accepted_by_smtp', 'partial_bounce', 'bounced'].includes(deliveryStatus)) throw badRequest('deliveryStatus is invalid');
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
      if (deliveryStatus === 'captured_local') {
        this.db.prepare('INSERT OR IGNORE INTO local_captures(id,tenant_id,project_id,message_id,to_json,created_at) VALUES(?,?,?,?,?,?)')
          .run(randomUUID(), job.tenant_id, job.project_id, job.message_id, job.to_json, current);
      }
      this.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
        .run(deliveryStatus, job.message_id, job.tenant_id, job.project_id);
      const jobStatus = deliveryStatus === 'captured_local' ? 'completed_local_capture' : 'completed_remote_delivery';
      const completed = this.db.prepare('UPDATE jobs SET status=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=NULL WHERE id=? AND lease_owner=?')
        .run(jobStatus, current, job.job_id, workerId);
      if (completed.changes !== 1) throw new Error('job lease was lost during completion');
      this.#recordEvent({ tenantId: job.tenant_id, projectId: job.project_id, messageId: job.message_id,
        type: deliveryStatus === 'captured_local' ? 'message.captured_local' : `message.${deliveryStatus}`, data: { messageId: job.message_id, status: deliveryStatus } });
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

  async deliverNext(options = {}) {
    this.#assertOpen();
    if (!this.smtpTransport) throw new Error('smtpTransport must be configured to deliver messages');
    const job = this.claimJob(options);
    if (!job) return null;
    for (const recipient of job.message.to) {
      this.db.prepare(`INSERT OR IGNORE INTO delivery_recipients(tenant_id,project_id,message_id,recipient,status,response_code,attempts,updated_at)
        VALUES(?,?,?,?,'queued',NULL,0,?)`).run(job.tenantId, job.projectId, job.messageId, recipient, now());
    }
    const pendingRecipients = this.db.prepare("SELECT recipient FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued' ORDER BY recipient")
      .all(job.tenantId, job.projectId, job.messageId).map((row) => row.recipient);
    try {
      const message = createMimeMessage(job.message, { messageId: job.messageId, dkim: this.smtpTransport.dkim });
      let result;
      if (this.smtpTransport.direct) {
        const accepted = [];
        const rejected = [];
        for (const recipient of pendingRecipients) {
          try {
            await sendDirectSmtp({ ...this.smtpTransport, sender: job.message.from, recipient, message, envelopeId: job.messageId });
            accepted.push(recipient);
          } catch (error) {
            rejected.push({ recipient, code: error.responseCode ?? (error.retryable === false ? 550 : 451) });
          }
        }
        if (!accepted.length && rejected.length) {
          throw Object.assign(new Error('all recipients were rejected or temporarily unavailable'), {
            code: rejected.every((item) => item.code >= 500) ? 'SMTP_PERMANENT_REJECTION' : 'SMTP_TEMPORARY_REJECTION',
            retryable: rejected.some((item) => item.code < 500), rejected,
          });
        }
        result = { accepted, rejected };
      } else {
        result = await sendSmtp({ ...this.smtpTransport, sender: job.message.from, recipients: pendingRecipients, message, envelopeId: job.messageId });
      }
      for (const recipient of result.accepted) {
        this.db.prepare("UPDATE delivery_recipients SET status='accepted',response_code=250,attempts=attempts+1,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND recipient=?")
          .run(now(), job.tenantId, job.projectId, job.messageId, recipient);
        this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId, type: 'delivery.accepted', data: { messageId: job.messageId, recipient, responseCode: 250 } });
      }
      for (const rejected of result.rejected) {
        const status = rejected.code >= 500 ? 'bounced' : 'queued';
        this.db.prepare('UPDATE delivery_recipients SET status=?,response_code=?,attempts=attempts+1,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND recipient=?')
          .run(status, rejected.code, now(), job.tenantId, job.projectId, job.messageId, rejected.recipient);
        this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId, type: status === 'bounced' ? 'delivery.bounced' : 'delivery.deferred',
          data: { messageId: job.messageId, recipient: rejected.recipient, responseCode: rejected.code } });
      }
      return this.#finishDeliveryJob(job, result.accepted, result.rejected);
    } catch (error) {
      for (const rejected of error.rejected ?? []) {
        const status = rejected.code >= 500 ? 'bounced' : 'queued';
        this.db.prepare('UPDATE delivery_recipients SET status=?,response_code=?,attempts=attempts+1,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND recipient=?')
          .run(status, rejected.code, now(), job.tenantId, job.projectId, job.messageId, rejected.recipient);
        this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId, type: status === 'bounced' ? 'delivery.bounced' : 'delivery.deferred',
          data: { messageId: job.messageId, recipient: rejected.recipient, responseCode: rejected.code } });
      }
      const retried = this.failJob({
        jobId: job.id,
        workerId: job.workerId,
        errorCode: error.retryable === false ? 'smtp_permanent_failure' : 'smtp_delivery_failure',
        retryDelayMs: this.smtpTransport.retryDelayMs ?? 1000,
        maxAttempts: error.retryable === false ? 1 : (this.smtpTransport.maxAttempts ?? 5),
      });
      if (!retried) return { id: job.messageId, status: 'lease_lost' };
      const state = this.db.prepare('SELECT status FROM jobs WHERE id=?').get(job.id)?.status;
      if (state === 'failed') {
        this.db.prepare("UPDATE delivery_recipients SET status='bounced',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued'")
          .run(now(), job.tenantId, job.projectId, job.messageId);
        const acceptedCount = this.db.prepare("SELECT count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='accepted'")
          .get(job.tenantId, job.projectId, job.messageId).count;
        this.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
          .run(acceptedCount ? 'partial_bounce' : 'bounced', job.messageId, job.tenantId, job.projectId);
        this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId, type: 'message.bounced',
          data: { messageId: job.messageId, code: error.code ?? 'SMTP_DELIVERY_FAILURE' } });
      }
      return { id: job.messageId, status: state === 'failed' ? 'bounced' : 'queued', errorCode: error.code ?? 'SMTP_DELIVERY_FAILURE' };
    }
  }

  #finishDeliveryJob(job, accepted, rejected) {
    const pending = this.db.prepare("SELECT count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued'")
      .get(job.tenantId, job.projectId, job.messageId).count;
    if (pending) {
      const retried = this.failJob({ jobId: job.id, workerId: job.workerId, errorCode: 'smtp_recipient_deferred',
        retryDelayMs: this.smtpTransport.retryDelayMs ?? 1000, maxAttempts: this.smtpTransport.maxAttempts ?? 5 });
      if (!retried) return { id: job.messageId, status: 'lease_lost', accepted, rejected };
      const state = this.db.prepare('SELECT status FROM jobs WHERE id=?').get(job.id)?.status;
      if (state === 'failed') {
        this.db.prepare("UPDATE delivery_recipients SET status='bounced',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued'")
          .run(now(), job.tenantId, job.projectId, job.messageId);
        const acceptedCount = this.db.prepare("SELECT count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='accepted'")
          .get(job.tenantId, job.projectId, job.messageId).count;
        this.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
          .run(acceptedCount ? 'partial_bounce' : 'bounced', job.messageId, job.tenantId, job.projectId);
        this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId, type: 'message.bounced', data: { messageId: job.messageId } });
        return { id: job.messageId, status: acceptedCount ? 'partial_bounce' : 'bounced', accepted, rejected };
      }
      return { id: job.messageId, status: 'queued', accepted, rejected };
    }
    const bouncedCount = this.db.prepare("SELECT count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='bounced'")
      .get(job.tenantId, job.projectId, job.messageId).count;
    const acceptedCount = this.db.prepare("SELECT count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='accepted'")
      .get(job.tenantId, job.projectId, job.messageId).count;
    const deliveryStatus = bouncedCount ? (acceptedCount ? 'partial_bounce' : 'bounced') : 'accepted_by_smtp';
    const completed = this.completeJob({ jobId: job.id, workerId: job.workerId, deliveryStatus });
    return { id: job.messageId, status: completed ? deliveryStatus : 'lease_lost', accepted, rejected };
  }

  startWorker({ workerId = randomUUID(), pollIntervalMs = 250, leaseMs = 30_000, onError = () => {} } = {}) {
    this.#assertOpen();
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10 || pollIntervalMs > 60_000) throw badRequest('pollIntervalMs is invalid');
    let stopped = false;
    let timer;
    let inFlight = null;
    const worker = { close: () => {
      stopped = true;
      clearTimeout(timer);
      this.workers.delete(worker);
      return inFlight ?? Promise.resolve();
    } };
    const tick = async () => {
      if (stopped || this.closed) return;
      inFlight = (async () => {
      try {
        if (this.smtpTransport) await this.deliverNext({ workerId, leaseMs });
        else this.processNext({ workerId, leaseMs });
        await this.dispatchEvents();
      } catch (error) {
        try { onError({ code: /^[A-Z0-9_]{1,50}$/.test(error.code ?? '') ? error.code : 'worker_error' }); } catch { /* observers must not crash the worker */ }
      }
      })();
      await inFlight;
      inFlight = null;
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

  listEvents({ apiKey, limit = 50 } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare(`SELECT id,event_type AS type,payload_json AS payload,status,attempts,created_at AS createdAt,delivered_at AS deliveredAt
      FROM delivery_events WHERE tenant_id=? AND project_id=? ORDER BY created_at DESC LIMIT ?`)
      .all(owner.tenant_id, owner.project_id, limit).map((row) => ({ ...row, payload: JSON.parse(row.payload) }));
  }

  async dispatchEvents({ limit = 20, nowMs = Date.now() } = {}) {
    this.#assertOpen();
    if (!this.webhook) return 0;
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    if (this.dispatchingEvents) return 0;
    this.dispatchingEvents = true;
    try {
    const due = new Date(nowMs).toISOString();
    const events = this.db.prepare("SELECT id,payload_json,attempts FROM delivery_events WHERE tenant_id=? AND project_id=? AND status='queued' AND available_at<=? ORDER BY created_at LIMIT ?")
      .all(this.webhook.tenantId, this.webhook.projectId, due, limit);
    let delivered = 0;
    for (const event of events) {
      const body = event.payload_json;
      const signature = createHmac('sha256', this.webhook.secret).update(body).digest('hex');
      let ok = false;
      try {
        const response = await fetch(this.webhook.url, { method: 'POST', redirect: 'error', headers: {
          'content-type': 'application/json', 'x-postry-event-id': event.id, 'x-postry-signature': `sha256=${signature}`,
        }, body, signal: AbortSignal.timeout(5000) });
        ok = response.ok;
      } catch { /* delivery outcome is persisted below without exposing endpoint details */ }
      const attempts = event.attempts + 1;
      if (ok) {
        this.db.prepare("UPDATE delivery_events SET status='sent',attempts=?,delivered_at=? WHERE id=? AND status='queued'")
          .run(attempts, now(), event.id);
        delivered += 1;
      } else {
        const exhausted = attempts >= (this.webhook.maxAttempts ?? 5);
        const delay = Math.min(3_600_000, 1000 * (2 ** Math.min(attempts - 1, 12)));
        this.db.prepare('UPDATE delivery_events SET status=?,attempts=?,available_at=? WHERE id=? AND status=\'queued\'')
          .run(exhausted ? 'failed' : 'queued', attempts, new Date(nowMs + delay).toISOString(), event.id);
      }
    }
    return delivered;
    } finally {
      this.dispatchingEvents = false;
    }
  }

  #applyDsn(report, tenantId, projectId) {
    if (!report) return;
    const message = this.db.prepare('SELECT id FROM messages WHERE id=? AND tenant_id=? AND project_id=?').get(report.messageId, tenantId, projectId);
    if (!message) return;
    const recipient = this.db.prepare('SELECT status FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND lower(recipient)=?')
      .get(tenantId, projectId, report.messageId, report.recipient);
    if (!recipient) return;
    const reportHash = createHash('sha256').update(JSON.stringify(report)).digest('hex');
    const inserted = this.db.prepare('INSERT OR IGNORE INTO dsn_reports(report_hash,tenant_id,project_id,message_id,recipient,action,created_at) VALUES(?,?,?,?,?,?,?)')
      .run(reportHash, tenantId, projectId, report.messageId, report.recipient, report.action, now());
    if (inserted.changes !== 1) return;
    if (report.action === 'failed') {
      this.db.prepare("UPDATE delivery_recipients SET status='bounced',response_code=?,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND lower(recipient)=?")
        .run(report.responseCode, now(), tenantId, projectId, report.messageId, report.recipient);
      const remaining = this.db.prepare("SELECT count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='accepted'")
        .get(tenantId, projectId, report.messageId).count;
      this.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
        .run(remaining ? 'partial_bounce' : 'bounced', report.messageId, tenantId, projectId);
      this.#recordEvent({ tenantId, projectId, messageId: report.messageId, type: 'delivery.bounced',
        data: { messageId: report.messageId, recipient: report.recipient, responseCode: report.responseCode, dsnStatus: report.status } });
    } else if (report.action === 'delayed') {
      this.#recordEvent({ tenantId, projectId, messageId: report.messageId, type: 'delivery.delayed',
        data: { messageId: report.messageId, recipient: report.recipient, dsnStatus: report.status } });
    } else if (report.action === 'delivered') {
      this.db.prepare("UPDATE delivery_recipients SET status='delivered_to_remote',response_code=?,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND lower(recipient)=?")
        .run(report.responseCode, now(), tenantId, projectId, report.messageId, report.recipient);
      this.db.prepare("UPDATE messages SET status='delivered_to_remote' WHERE id=? AND tenant_id=? AND project_id=? AND NOT EXISTS (SELECT 1 FROM delivery_recipients WHERE message_id=? AND status NOT IN ('delivered_to_remote','bounced'))")
        .run(report.messageId, tenantId, projectId, report.messageId);
      this.#recordEvent({ tenantId, projectId, messageId: report.messageId, type: 'delivery.confirmed_by_dsn',
        data: { messageId: report.messageId, recipient: report.recipient, dsnStatus: report.status } });
    }
  }

  listMailboxMessages({ apiKey, mailboxId, limit = 50 } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    const mailbox = this.db.prepare('SELECT id FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id);
    if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
    return this.db.prepare('SELECT id,envelope_from AS "from",subject,text_body AS text,html_body AS html,status,message_id_header AS messageId,in_reply_to AS inReplyTo,references_json AS referencesJson,auth_results_json AS authResultsJson,created_at AS createdAt FROM inbound_messages WHERE mailbox_id=? AND tenant_id=? AND project_id=? ORDER BY created_at DESC LIMIT ?')
      .all(mailboxId, owner.tenant_id, owner.project_id, limit)
      .map((row) => ({ ...row, references: JSON.parse(row.referencesJson), authResults: JSON.parse(row.authResultsJson), referencesJson: undefined, authResultsJson: undefined }));
  }

  listThreads({ apiKey, mailboxId, limit = 50 } = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    const messages = this.listMailboxMessages({ apiKey, mailboxId, limit: 100 });
    const groups = new Map();
    for (const message of messages) {
      const references = Array.isArray(message.references) ? message.references : String(message.references ?? '').match(/<[^>]+>/g) ?? [];
      const reference = references[0] ?? message.inReplyTo ?? message.messageId;
      const key = reference || `${message.from ?? ''}:${message.subject.trim().toLowerCase().replace(/^(re|fw|fwd):\s*/i, '')}`;
      const thread = groups.get(key) ?? { id: key, subject: message.subject, messages: [] };
      thread.messages.push(message);
      groups.set(key, thread);
    }
    return [...groups.values()].slice(0, limit);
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
      const readJson = async (limit = MAX_MESSAGE_BYTES + 8192) => {
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
          size += chunk.length;
          if (size > limit) throw Object.assign(new Error('request exceeds limit'), { statusCode: 413 });
          chunks.push(chunk);
        }
        return JSON.parse(Buffer.concat(chunks).toString('utf8'));
      };
      const apiKey = (req.headers.authorization ?? '').startsWith('Bearer ')
        ? req.headers.authorization.slice(7) : undefined;
      const handle = async (operation, successStatus = 200) => {
        try { return sendJson(successStatus, await operation()); }
        catch (error) {
          const status = error.statusCode ?? (error instanceof SyntaxError ? 400 : 500);
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      };
      const dashboardFile = DASHBOARD_FILES.get(req.url?.split('?')[0]);
      if (req.method === 'GET' && dashboardFile) {
        res.writeHead(200, { 'content-type': dashboardFile[1], 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
          'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
        return res.end(readFileSync(new URL(dashboardFile[0], import.meta.url)));
      }
      if (req.method === 'GET' && req.url === '/api/v1/health') return sendJson(200, { status: 'ok', mode: 'local' });
      if (req.method === 'GET' && /^\/api\/v1\/mailboxes(?:\?|$)/.test(req.url ?? '')) {
        return handle(() => {
          const url = new URL(req.url, 'http://127.0.0.1');
          return { data: this.listMailboxes({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) };
        });
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/drafts')) {
        return handle(() => {
          const url = new URL(req.url, 'http://127.0.0.1');
          return { data: this.listDrafts({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) };
        });
      }
      if (req.method === 'POST' && req.url === '/api/v1/drafts') {
        return handle(async () => this.saveDraft({ ...await readJson(), apiKey }), 201);
      }
      const draftSendRoute = req.url?.match(/^\/api\/v1\/drafts\/([^/?]+)\/send$/);
      if (req.method === 'POST' && draftSendRoute) {
        return handle(() => this.sendDraft({ apiKey, id: decodeURIComponent(draftSendRoute[1]), idempotencyKey: req.headers['idempotency-key'] }), 202);
      }
      if (req.method === 'POST' && req.url === '/api/v1/templates') {
        return handle(async () => this.saveTemplate({ ...await readJson(), apiKey }), 201);
      }
      const renderTemplateRoute = req.url?.match(/^\/api\/v1\/templates\/([^/?]+)\/render$/);
      if (req.method === 'POST' && renderTemplateRoute) {
        return handle(async () => {
          const input = await readJson();
          return this.renderTemplate({ apiKey, name: decodeURIComponent(renderTemplateRoute[1]), variables: input?.variables ?? {} });
        });
      }
      const aliasRoute = req.url?.match(/^\/api\/v1\/mailboxes\/([^/]+)\/aliases$/);
      if (req.method === 'POST' && aliasRoute) {
        return handle(async () => this.createAlias({ apiKey, mailboxId: decodeURIComponent(aliasRoute[1]), address: (await readJson())?.address }), 201);
      }
      const threadsRoute = req.url?.match(/^\/api\/v1\/mailboxes\/([^/]+)\/threads(?:\?(.*))?$/);
      if (req.method === 'GET' && threadsRoute) {
        return handle(() => {
          const url = new URL(req.url, 'http://127.0.0.1');
          return { data: this.listThreads({ apiKey, mailboxId: decodeURIComponent(threadsRoute[1]), limit: Number(url.searchParams.get('limit') ?? 50) }) };
        });
      }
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
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/events')) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const url = new URL(req.url, 'http://127.0.0.1');
          return sendJson(200, { data: this.listEvents({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) });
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

  listenSmtp({ host = '127.0.0.1', port = 0, maxMessageBytes = MAX_MESSAGE_BYTES, key, cert, requireTls = false, domainAuth = {}, onError = () => {} } = {}) {
    this.#assertOpen();
    const loopback = ['127.0.0.1', '::1', 'localhost'].includes(host);
    if (!loopback && !this.allowPublicSmtp) throw new Error('public SMTP listener requires allowPublicSmtp: true');
    if (!loopback && (!key || !cert || !domainAuth.verifySpf || !domainAuth.verifyDmarc)) {
      throw new Error('public SMTP listener requires TLS and SPF/DMARC validation');
    }
    if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024 || maxMessageBytes > 10 * 1024 * 1024) throw badRequest('maxMessageBytes must be from 1024 to 10485760');
    if ((key && !cert) || (!key && cert)) throw badRequest('SMTP TLS requires both key and cert');
    const smtp = new SMTPServer({
      name: 'localhost',
      ...(key && cert ? { key, cert } : {}),
      secure: false,
      authOptional: true,
      disabledCommands: ['AUTH'],
      hideSTARTTLS: !key || !cert,
      size: maxMessageBytes,
      maxClients: 20,
      disableReverseLookup: true,
      logger: false,
      onConnect: (session, callback) => {
        if (!this.allowPublicSmtp && !['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(session.remoteAddress)) {
          return callback(Object.assign(new Error('local receiver only'), { responseCode: 554 }));
        }
        callback();
      },
      onRcptTo: (address, _session, callback) => {
        if (requireTls && !_session.secure) return callback(Object.assign(new Error('TLS is required'), { responseCode: 530 }));
        try {
          const mailboxes = this.db.prepare(`SELECT id FROM mailboxes WHERE lower(address)=?
            UNION ALL SELECT mailbox_id AS id FROM mailbox_aliases WHERE lower(address)=? LIMIT 2`).all(address.address.toLowerCase(), address.address.toLowerCase());
          if (mailboxes.length !== 1) return callback(Object.assign(new Error('recipient not accepted'), { responseCode: 550 }));
          callback();
        } catch {
          callback(Object.assign(new Error('temporary storage error'), { responseCode: 451 }));
        }
      },
      onMailFrom: (address, session, callback) => {
        if (!domainAuth.verifySpf) return callback();
        void evaluateSpf({ ip: session.remoteAddress, mailFrom: address.address, helo: session.hostNameAppearsAs, resolver: domainAuth.resolver })
          .then((result) => { session.postrySpf = result; callback(); })
          .catch(() => { session.postrySpf = { result: 'temperror', domain: address.address.split('@').at(-1) }; callback(); });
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
          void simpleParser(raw).then(async (parsed) => {
            const fromAddress = parsed.from?.value?.[0]?.address ?? '';
            const fromDomain = fromAddress.split('@').at(-1)?.toLowerCase() ?? '';
            const envelopeDomain = session.envelope.mailFrom?.address?.split('@').at(-1)?.toLowerCase() ?? '';
            const authResults = { spf: session.postrySpf ?? { result: 'none' }, dkim: [], dmarc: { result: 'none', policy: 'none' } };
            if (domainAuth.verifyDmarc && fromDomain) {
              authResults.dkim = [await verifyDkim(raw.toString('utf8'), { resolveTxt: domainAuth.resolver?.resolveTxt })];
              authResults.dmarc = await evaluateDmarc({ fromDomain, envelopeDomain, spfResult: authResults.spf,
                dkimResults: authResults.dkim, resolver: domainAuth.resolver, organizationalDomain: domainAuth.organizationalDomain });
              if (authResults.dmarc.policy === 'reject' && authResults.dmarc.result !== 'pass') {
                return finish(Object.assign(new Error('message rejected by DMARC policy'), { responseCode: 550 }));
              }
            }
            const status = authResults.dmarc.policy === 'quarantine' && authResults.dmarc.result !== 'pass' ? 'quarantined' : 'accepted';
            const recipients = session.envelope.rcptTo.map((recipient) => recipient.address.toLowerCase());
            this.db.exec('BEGIN IMMEDIATE');
            try {
              const store = this.db.prepare(`INSERT INTO inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,raw_mime,created_at,status,auth_results_json,message_id_header,in_reply_to,references_json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
              for (const recipient of recipients) {
                const mailbox = this.db.prepare(`SELECT id,tenant_id,project_id FROM mailboxes WHERE lower(address)=?
                  UNION ALL SELECT m.id,m.tenant_id,m.project_id FROM mailbox_aliases a JOIN mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=? LIMIT 1`)
                  .get(recipient, recipient);
                if (!mailbox) throw Object.assign(new Error('recipient no longer exists'), { responseCode: 451 });
                store.run(randomUUID(), mailbox.tenant_id, mailbox.project_id, mailbox.id, session.envelope.mailFrom?.address ?? null,
                  parsed.subject ?? '', parsed.text ?? '', typeof parsed.html === 'string' ? parsed.html : '', raw, now(), status, JSON.stringify(authResults),
                  parsed.messageId ?? null, parsed.inReplyTo ?? null,
                  JSON.stringify(Array.isArray(parsed.references) ? parsed.references : (String(parsed.references ?? '').match(/<[^>]+>/g) ?? [])));
                this.#applyDsn(parseDeliveryStatusReport(raw.toString('utf8')), mailbox.tenant_id, mailbox.project_id);
                this.#recordEvent({ tenantId: mailbox.tenant_id, projectId: mailbox.project_id, type: 'inbound.received',
                  data: { mailboxId: mailbox.id, recipient, status, authResults } });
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

  async backup({ destination } = {}) {
    this.#assertOpen();
    if (typeof destination !== 'string' || !destination) throw new TypeError('backup destination is required');
    const target = resolve(destination);
    if (target === this.databasePath) throw new TypeError('backup destination must differ from the active database');
    if (existsSync(target)) throw Object.assign(new Error('backup destination already exists'), { code: 'EEXIST' });
    mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
    this.db.exec(`VACUUM INTO '${target.replaceAll("'", "''")}'`);
    try { chmodSync(target, 0o600); } catch { /* platform may not support POSIX modes */ }
    return { path: target, sha256: await fileSha256(target), sizeBytes: statSync(target).size };
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await Promise.all([...this.workers].map((worker) => worker.close()));
    await Promise.all([...this.listeners].map((listenerClose) => listenerClose()));
    this.listeners.clear();
    this.db.close();
  }
}
