import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, copyFileSync, createReadStream, existsSync, linkSync, mkdirSync, mkdtempSync, rmdirSync, statSync, unlinkSync, constants } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createServer } from 'node:http';
import { SMTPServer } from 'smtp-server';
import { simpleParser } from 'mailparser';
import { createMimeMessage } from './mime.js';
import { attemptDelivery, deliveryRetryDelay, retriesExhausted, finalStatus, validateResolution, DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_WINDOW_MS, messageReference, matchesReference } from './delivery.js';
import { evaluateDmarc, evaluateSpf } from './domain-auth.js';
import { normalizeScopes, normalizeInstant, normalizeLimits, forbidden, limitReached, connectionLimiter, REVALIDATE_AFTER_MS, REVALIDATE_MISSES } from './access.js';
import { createVault, encryptionContext } from './vault.js';
import { validateWebhook, postWebhook, webhookRetryDelay } from './webhook.js';
import { verifyDkim } from './dkim.js';
import { parseDeliveryStatusReport } from './dsn.js';
import { readFileSync } from 'node:fs';
import { resolveTxt } from 'node:dns/promises';
import { normalizeMailDomain, domainOfAddress, domainVerificationRecord } from './domain-verification.js';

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

const cursor = (before) => {
  const value = normalizeInstant(before, 'before');
  return { args: value ? [value] : [], sql: (column) => (value ? `AND ${column}<?` : '') };
};

export class Postry {
  static async create(options = {}) {
    if (options.mode && options.mode !== 'local') throw new Error('Only local mode is available in this release');
    const dataDir = resolve(options.dataDir ?? './postry-data');
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const databasePath = resolve(dataDir, options.databaseFile ?? 'postry.sqlite');
    const db = new DatabaseSync(databasePath, { enableForeignKeyConstraints: true, timeout: 5000 });
    db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL;');
    db.exec(`
      CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS smtp_rate_limits (scope TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, name TEXT NOT NULL, created_at TEXT NOT NULL,
        UNIQUE (tenant_id, id), FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS verified_domains (domain TEXT NOT NULL COLLATE NOCASE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
        verification_digest BLOB NOT NULL, created_at TEXT NOT NULL, verified_at TEXT,
        PRIMARY KEY(domain,tenant_id,project_id),
        FOREIGN KEY (tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL,
        digest BLOB NOT NULL UNIQUE, created_at TEXT NOT NULL, revoked_at TEXT, expires_at TEXT,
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
      CREATE TABLE IF NOT EXISTS draft_sends (tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, draft_id TEXT NOT NULL, message_id TEXT NOT NULL,
        idempotency_key TEXT, created_at TEXT NOT NULL, PRIMARY KEY(tenant_id,project_id,draft_id),
        FOREIGN KEY (tenant_id,project_id,message_id) REFERENCES messages(tenant_id,project_id,id) ON DELETE CASCADE,
        FOREIGN KEY (tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS mailbox_aliases (id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL,
        address TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
        FOREIGN KEY (tenant_id, project_id, mailbox_id) REFERENCES mailboxes(tenant_id, project_id, id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS mailbox_addresses (address TEXT PRIMARY KEY COLLATE NOCASE);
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
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=6').get()) {
      db.exec('BEGIN IMMEDIATE');
      try {
        // Preserve legacy rows even when an earlier release admitted collisions.
        // The unique registry blocks new collisions; the legacy addresses stay
        // ambiguous and SMTP recipient lookup rejects them until an operator repairs ownership.
        db.exec(`INSERT OR IGNORE INTO mailbox_addresses(address) SELECT lower(address) FROM mailboxes
          UNION SELECT lower(address) FROM mailbox_aliases;
          INSERT INTO schema_migrations(version, applied_at) VALUES (6, strftime('%Y-%m-%dT%H:%M:%fZ','now'));`);
        db.exec('COMMIT');
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    }
    db.exec(`CREATE INDEX IF NOT EXISTS jobs_queue_ready_idx ON jobs(status,created_at,id,available_at,lease_expires_at);
      CREATE INDEX IF NOT EXISTS inbound_mailbox_listing_idx ON inbound_messages(mailbox_id,tenant_id,project_id,created_at DESC);
      CREATE INDEX IF NOT EXISTS messages_scope_listing_idx ON messages(tenant_id,project_id,created_at DESC);
      CREATE INDEX IF NOT EXISTS delivery_events_scope_listing_idx ON delivery_events(tenant_id,project_id,created_at DESC);`);
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (7, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    db.exec("INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (8, strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=9').get()) {
      db.exec(`BEGIN IMMEDIATE;
        CREATE TABLE verified_domains_v9 (domain TEXT NOT NULL COLLATE NOCASE, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL,
          verification_digest BLOB NOT NULL, created_at TEXT NOT NULL, verified_at TEXT,
          PRIMARY KEY(domain,tenant_id,project_id),
          FOREIGN KEY (tenant_id,project_id) REFERENCES projects(tenant_id,id) ON DELETE CASCADE);
        INSERT INTO verified_domains_v9 SELECT domain,tenant_id,project_id,verification_digest,created_at,verified_at FROM verified_domains;
        DROP TABLE verified_domains;
        ALTER TABLE verified_domains_v9 RENAME TO verified_domains;
        CREATE UNIQUE INDEX verified_domains_verified_owner ON verified_domains(domain) WHERE verified_at IS NOT NULL;
        INSERT INTO schema_migrations(version,applied_at) VALUES (9,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
        COMMIT;`);
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=10').get()) {
      const keyColumns = db.prepare('PRAGMA table_info(api_keys)').all();
      if (!keyColumns.some((column) => column.name === 'expires_at')) db.exec('ALTER TABLE api_keys ADD COLUMN expires_at TEXT');
      db.exec("INSERT INTO schema_migrations(version,applied_at) VALUES(10,strftime('%Y-%m-%dT%H:%M:%fZ','now'));");
    }
    if (!db.prepare('SELECT 1 FROM schema_migrations WHERE version=11').get()) {
      db.exec(`BEGIN IMMEDIATE;
        ALTER TABLE api_keys ADD COLUMN scopes TEXT NOT NULL DEFAULT 'read,send,manage';
        ALTER TABLE verified_domains ADD COLUMN checked_at TEXT;
        ALTER TABLE verified_domains ADD COLUMN misses INTEGER NOT NULL DEFAULT 0;
        INSERT INTO schema_migrations(version,applied_at) VALUES (11,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
        COMMIT;`);
    }
    for (const file of [databasePath, `${databasePath}-wal`, `${databasePath}-shm`]) {
      try { if (existsSync(file)) chmodSync(file, 0o600); } catch { /* platform may not support POSIX modes */ }
    }
    return new Postry(db, dataDir, databasePath, { maxPendingJobs: options.queue?.maxPendingJobs ?? 1000, smtpTransport: options.smtpTransport ?? null,
      webhook: options.webhook ?? null, limits: options.limits, encryption: options.encryption, allowPublicSmtp: options.allowPublicSmtp === true, domainResolver: options.domainResolver ?? { resolveTxt } });
  }

  static async restore({ backupPath, dataDir, sha256, ...options } = {}) {
    if (typeof backupPath !== 'string' || !backupPath || typeof dataDir !== 'string' || !dataDir) throw new TypeError('backupPath and dataDir are required');
    const source = resolve(backupPath);
    const targetDir = resolve(dataDir);
    const target = resolve(targetDir, options.databaseFile ?? 'postry.sqlite');
    if (!existsSync(source)) throw Object.assign(new Error('backup file not found'), { code: 'ENOENT' });
    if (sha256 !== undefined && await fileSha256(source) !== sha256) throw new Error('backup checksum does not match');
    // A leftover journal from another database would be replayed over the restored copy.
    if (['-wal', '-shm', '-journal'].some((suffix) => existsSync(`${target}${suffix}`))) throw Object.assign(new Error('destination has leftover journal files'), { code: 'EEXIST' });
    const backupDb = new DatabaseSync(source, { readOnly: true });
    try {
      const integrity = backupDb.prepare('PRAGMA integrity_check').all();
      if (integrity.length !== 1 || integrity[0].integrity_check !== 'ok') throw new Error('backup integrity check failed');
    } finally { backupDb.close(); }
    mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    copyFileSync(source, target, constants.COPYFILE_EXCL);
    try { chmodSync(target, 0o600); } catch { /* platform may not support POSIX modes */ }
    return Postry.create({ ...options, dataDir: targetDir, databaseFile: options.databaseFile ?? 'postry.sqlite' });
  }

  constructor(db, dataDir, databasePath, { maxPendingJobs, smtpTransport, webhook, allowPublicSmtp, domainResolver, limits, encryption }) {
    this.limits = normalizeLimits(limits);
    this.vault = createVault(encryption);
    this.revalidatedAt = 0;
    if (!Number.isInteger(maxPendingJobs) || maxPendingJobs < 1 || maxPendingJobs > 100_000) throw new RangeError('queue.maxPendingJobs must be an integer from 1 to 100000');
    this.db = db;
    this.dataDir = dataDir;
    this.databasePath = databasePath;
    db.exec('CREATE TABLE IF NOT EXISTS instance_secrets (name TEXT PRIMARY KEY, value BLOB NOT NULL)');
    db.prepare("INSERT OR IGNORE INTO instance_secrets(name,value) VALUES('dsn',?)").run(randomBytes(32));
    this.dsnSecret = db.prepare("SELECT value FROM instance_secrets WHERE name='dsn'").get().value;
    this.maxPendingJobs = maxPendingJobs;
    this.retryWindowMs = smtpTransport?.retryWindowMs ?? DEFAULT_RETRY_WINDOW_MS;
    if (!Number.isInteger(this.retryWindowMs) || this.retryWindowMs < 60_000 || this.retryWindowMs > 30 * 24 * 60 * 60 * 1000) throw new RangeError('smtpTransport.retryWindowMs must be from 60000 to 2592000000');
    if (smtpTransport !== null && (!smtpTransport || (!smtpTransport.direct && typeof smtpTransport.host !== 'string'))) throw new TypeError('smtpTransport.host is required unless direct MX delivery is enabled');
    this.smtpTransport = smtpTransport;
    this.webhook = validateWebhook(webhook);
    this.dispatchingEvents = false;
    this.allowPublicSmtp = allowPublicSmtp;
    this.domainResolver = domainResolver;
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
    if (!this.db.prepare('SELECT 1 FROM tenants WHERE id=?').get(tenantId)) {
      if (tenantId !== 'local') throw Object.assign(new Error('tenant not found'), { statusCode: 404 });
      this.createTenant({ id: 'local', name: 'Local' });
    }
    if (typeof name !== 'string' || !name.trim() || name.length > 200) throw badRequest('name is required and must be at most 200 characters');
    this.db.prepare('INSERT INTO projects(id,tenant_id,name,created_at) VALUES(?,?,?,?)').run(id, tenantId, name.trim(), now());
    return { id, tenantId, name: name.trim() };
  }

  createApiKey({ tenantId, projectId, name, expiresAt = null, scopes }) {
    this.#assertOpen();
    if (typeof name !== 'string' || !name.trim() || name.length > 100) throw badRequest('name is required and must be at most 100 characters');
    const expiry = normalizeInstant(expiresAt, 'expiresAt');
    const granted = normalizeScopes(scopes);
    const secret = `ptry_${randomBytes(32).toString('base64url')}`;
    const id = randomUUID();
    this.db.prepare('INSERT INTO api_keys(id,tenant_id,project_id,name,digest,created_at,expires_at,scopes) VALUES(?,?,?,?,?,?,?,?)')
      .run(id, tenantId, projectId, name.trim(), digest(secret), now(), expiry, granted);
    return { id, tenantId, projectId, name: name.trim(), expiresAt: expiry, scopes: granted.split(','), secret };
  }

  // Issues a replacement with the same name, scopes and expiry, then revokes the old key.
  rotateApiKey({ tenantId, projectId, keyId }) {
    this.#assertOpen();
    const old = this.db.prepare('SELECT name,scopes,expires_at FROM api_keys WHERE id=? AND tenant_id=? AND project_id=? AND revoked_at IS NULL')
      .get(keyId, tenantId, projectId);
    if (!old) throw Object.assign(new Error('API key not found'), { statusCode: 404 });
    const next = this.createApiKey({ tenantId, projectId, name: old.name, expiresAt: old.expires_at, scopes: old.scopes.split(',') });
    this.revokeApiKey({ tenantId, projectId, keyId });
    return next;
  }

  createDomain({ apiKey, domain }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'manage');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const normalized = normalizeMailDomain(domain);
    if (!this.smtpTransport && owner.tenant_id === 'local' && normalized.endsWith('.test')) {
      return { domain: normalized, verified: true, localOnly: true };
    }
    this.#assertRoom('verified_domains', 'domains', owner);
    const token = randomBytes(32).toString('base64url');
    try {
      this.db.prepare('INSERT INTO verified_domains(domain,tenant_id,project_id,verification_digest,created_at) VALUES(?,?,?,?,?)')
        .run(normalized, owner.tenant_id, owner.project_id, digest(token), now());
    } catch (error) {
      if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) throw Object.assign(new Error('domain verification is already pending for this project'), { statusCode: 409 });
      throw error;
    }
    return { domain: normalized, verified: false, verificationRecord: domainVerificationRecord(normalized, token) };
  }

  async verifyDomain({ apiKey, domain, resolver = this.domainResolver } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'manage');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const normalized = normalizeMailDomain(domain);
    const record = this.db.prepare('SELECT verification_digest,verified_at FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=?')
      .get(normalized, owner.tenant_id, owner.project_id);
    if (!record) throw Object.assign(new Error('domain not found'), { statusCode: 404 });
    if (record.verified_at) return { domain: normalized, verified: true, verifiedAt: record.verified_at };
    let txt;
    try { txt = await resolver.resolveTxt(`_postry-verification.${normalized}`); }
    catch (error) {
      if (['ENODATA', 'ENOTFOUND'].includes(error.code)) throw Object.assign(new Error('domain verification TXT record not found'), { statusCode: 403 });
      throw Object.assign(new Error('domain verification DNS lookup failed'), { statusCode: 503 });
    }
    const values = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
    const match = values.find((value) => value.startsWith('postry-verification='));
    const supplied = match ? digest(match.slice('postry-verification='.length)) : null;
    if (!supplied || supplied.length !== record.verification_digest.length || !timingSafeEqual(supplied, record.verification_digest)) {
      throw Object.assign(new Error('domain verification TXT value does not match'), { statusCode: 403 });
    }
    const verifiedAt = now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const competitor = this.db.prepare('SELECT tenant_id,project_id FROM verified_domains WHERE domain=? AND verified_at IS NOT NULL AND (tenant_id<>? OR project_id<>?)')
        .get(normalized, owner.tenant_id, owner.project_id);
      if (competitor) throw Object.assign(new Error('domain is already verified by another project'), { statusCode: 409 });
      const update = this.db.prepare('UPDATE verified_domains SET verified_at=? WHERE domain=? AND tenant_id=? AND project_id=? AND verified_at IS NULL')
        .run(verifiedAt, normalized, owner.tenant_id, owner.project_id);
      if (!update.changes) {
        const current = this.db.prepare('SELECT verified_at FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=?').get(normalized, owner.tenant_id, owner.project_id);
        if (!current) throw Object.assign(new Error('domain not found'), { statusCode: 404 });
        this.db.exec('COMMIT');
        return { domain: normalized, verified: true, verifiedAt: current.verified_at };
      }
      this.db.exec('COMMIT');
      return { domain: normalized, verified: true, verifiedAt };
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }

  listDomains({ apiKey } = {}) {
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    return this.db.prepare('SELECT domain,verified_at AS verifiedAt FROM verified_domains WHERE tenant_id=? AND project_id=? ORDER BY domain')
      .all(owner.tenant_id, owner.project_id).map((row) => ({ ...row, verified: Boolean(row.verifiedAt) }));
  }

  #requireVerifiedDomain(owner, address, resource) {
    const domain = domainOfAddress(address);
    if (!this.smtpTransport && owner.tenant_id === 'local' && domain.endsWith('.test')) return;
    const verified = this.db.prepare('SELECT 1 FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=? AND verified_at IS NOT NULL')
      .get(domain, owner.tenant_id, owner.project_id);
    if (!verified) throw Object.assign(new Error(`${resource} domain has not been verified for this project`), { statusCode: 403 });
  }

  revokeApiKey({ tenantId, projectId, keyId }) {
    this.#assertOpen();
    const result = this.db.prepare('UPDATE api_keys SET revoked_at=? WHERE id=? AND tenant_id=? AND project_id=? AND revoked_at IS NULL')
      .run(now(), keyId, tenantId, projectId);
    return result.changes === 1;
  }

  #authenticate(secret, scope) {
    if (typeof secret !== 'string' || secret.length < 20 || secret.length > 256) return null;
    const key = this.db.prepare('SELECT tenant_id,project_id,scopes FROM api_keys WHERE digest=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)')
      .get(digest(secret), now());
    if (!key) return null;
    if (scope && !key.scopes.split(',').includes(scope)) throw forbidden(scope);
    return key;
  }

  #assertRoom(table, resource, owner) {
    const { count } = this.db.prepare(`SELECT count(*) AS count FROM ${table} WHERE tenant_id=? AND project_id=?`).get(owner.tenant_id, owner.project_id);
    if (count >= this.limits[resource]) throw limitReached(resource);
  }

  #require(apiKey, scope) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, scope);
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    return owner;
  }

  #openBodies(row, table, id = row.id, tenantId = row.tenant_id ?? row.tenantId, projectId = row.project_id ?? row.projectId) {
    return { ...row,
      text: this.vault.open(row.text, encryptionContext(table, id, 'text_body', tenantId, projectId)),
      html: this.vault.open(row.html, encryptionContext(table, id, 'html_body', tenantId, projectId)) };
  }

  #transaction(work) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      this.db.exec('COMMIT');
      return result;
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }

  deleteMailbox({ apiKey, id } = {}) {
    const owner = this.#require(apiKey, 'manage');
    const scope = [owner.tenant_id, owner.project_id, String(id)];
    return this.#transaction(() => {
      const mailbox = this.db.prepare('SELECT address FROM mailboxes WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
      if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
      const aliases = this.db.prepare('SELECT address FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND mailbox_id=?').all(...scope);
      for (const { address } of [mailbox, ...aliases]) this.db.prepare('DELETE FROM mailbox_addresses WHERE address=?').run(address.toLowerCase());
      this.db.prepare('DELETE FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND mailbox_id=?').run(...scope);
      this.db.prepare('DELETE FROM inbound_messages WHERE tenant_id=? AND project_id=? AND mailbox_id=?').run(...scope);
      this.db.prepare('DELETE FROM mailboxes WHERE tenant_id=? AND project_id=? AND id=?').run(...scope);
      return { id: String(id), deleted: true };
    });
  }

  deleteAlias({ apiKey, id } = {}) {
    const owner = this.#require(apiKey, 'manage');
    const scope = [owner.tenant_id, owner.project_id, String(id)];
    return this.#transaction(() => {
      const alias = this.db.prepare('SELECT address FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
      if (!alias) throw Object.assign(new Error('alias not found'), { statusCode: 404 });
      this.db.prepare('DELETE FROM mailbox_addresses WHERE address=?').run(alias.address.toLowerCase());
      this.db.prepare('DELETE FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND id=?').run(...scope);
      return { id: String(id), deleted: true };
    });
  }

  #deleteOne(apiKey, scope, sql, value, resource) {
    const owner = this.#require(apiKey, scope);
    if (!this.db.prepare(sql).run(owner.tenant_id, owner.project_id, String(value)).changes) throw Object.assign(new Error(`${resource} not found`), { statusCode: 404 });
    return { deleted: true };
  }

  deleteDomain({ apiKey, domain } = {}) {
    return this.#deleteOne(apiKey, 'manage', 'DELETE FROM verified_domains WHERE tenant_id=? AND project_id=? AND domain=?', normalizeMailDomain(domain), 'domain');
  }

  deleteDraft({ apiKey, id } = {}) {
    return this.#deleteOne(apiKey, 'send', 'DELETE FROM drafts WHERE tenant_id=? AND project_id=? AND id=?', id, 'draft');
  }

  deleteTemplate({ apiKey, name } = {}) {
    return this.#deleteOne(apiKey, 'manage', 'DELETE FROM templates WHERE tenant_id=? AND project_id=? AND name=?', name, 'template');
  }

  // Retention: removes finished outbound mail, inbound mail and events older than the cutoff.
  purge({ apiKey, before } = {}) {
    const owner = this.#require(apiKey, 'manage');
    const cutoff = normalizeInstant(before, 'before');
    if (!cutoff) throw badRequest('before is required');
    const scope = [owner.tenant_id, owner.project_id, cutoff];
    const finished = `SELECT id FROM messages WHERE tenant_id=? AND project_id=? AND created_at<?
      AND status IN ('captured_local','accepted_by_smtp','partial_bounce','bounced','delivered_to_remote','failed')`;
    return this.#transaction(() => {
      for (const table of ['draft_sends', 'delivery_recipients', 'dsn_reports', 'local_captures', 'jobs']) {
        this.db.prepare(`DELETE FROM ${table} WHERE message_id IN (${finished})`).run(...scope);
      }
      this.db.prepare(`UPDATE delivery_events SET message_id=NULL WHERE message_id IN (${finished})`).run(...scope);
      const events = this.db.prepare('DELETE FROM delivery_events WHERE tenant_id=? AND project_id=? AND created_at<?').run(...scope).changes;
      const messages = this.db.prepare(`DELETE FROM messages WHERE id IN (${finished})`).run(...scope).changes;
      const inbound = this.db.prepare('DELETE FROM inbound_messages WHERE tenant_id=? AND project_id=? AND created_at<?').run(...scope).changes;
      return { messages: Number(messages), inbound: Number(inbound), events: Number(events) };
    });
  }

  // Rewrites stored bodies under the active key; run after rotating it and before dropping the old one.
  reencrypt() {
    this.#assertOpen();
    let rows = 0;
    for (const [table, columns] of [['drafts', ['text_body', 'html_body']], ['templates', ['text_body', 'html_body']],
      ['messages', ['text_body', 'html_body']], ['inbound_messages', ['text_body', 'html_body', 'raw_mime']]]) {
      for (const { id } of this.db.prepare(`SELECT id FROM ${table}`).all()) {
        this.#transaction(() => {
          const row = this.db.prepare(`SELECT tenant_id,project_id,${columns.join(',')} FROM ${table} WHERE id=?`).get(id);
          const stale = columns.filter((column) => this.vault.stale(row[column]));
          if (!stale.length) return;
          const context = (column) => encryptionContext(table, id, column, row.tenant_id, row.project_id);
          const values = stale.map((column) => (column === 'raw_mime'
            ? this.vault.sealBytes(this.vault.openBytes(row[column], context(column)), context(column))
            : this.vault.seal(this.vault.open(row[column], context(column)), context(column))));
          this.db.prepare(`UPDATE ${table} SET ${stale.map((column) => `${column}=?`).join(',')} WHERE id=?`).run(...values, id);
          rows += 1;
        });
      }
    }
    return { rows };
  }

  // Ownership is not permanent: a domain whose proof stays absent is unverified.
  async revalidateDomains({ resolver = this.domainResolver, now: at = new Date(), limit = 20 } = {}) {
    this.#assertOpen();
    const due = new Date(at.getTime() - REVALIDATE_AFTER_MS).toISOString();
    const domains = this.db.prepare(`SELECT domain,tenant_id,project_id,verification_digest,misses FROM verified_domains
      WHERE verified_at IS NOT NULL AND coalesce(checked_at,verified_at)<=? ORDER BY coalesce(checked_at,verified_at) LIMIT ?`).all(due, limit);
    let revoked = 0;
    for (const row of domains) {
      let proven = false;
      try {
        const txt = await resolver.resolveTxt(`_postry-verification.${row.domain}`);
        proven = txt.map((parts) => (Array.isArray(parts) ? parts.join('') : String(parts)))
          .some((value) => value.startsWith('postry-verification=') && digest(value.slice('postry-verification='.length)).equals(row.verification_digest));
      } catch (error) {
        if (!['ENODATA', 'ENOTFOUND'].includes(error.code)) continue; // a DNS outage is not evidence
      }
      if (this.closed) break;
      const misses = proven ? 0 : row.misses + 1;
      const revoke = misses >= REVALIDATE_MISSES;
      if (revoke) revoked += 1;
      this.db.prepare(`UPDATE verified_domains SET checked_at=?,misses=?,verified_at=CASE WHEN ? THEN NULL ELSE verified_at END
        WHERE domain=? AND tenant_id=? AND project_id=?`).run(at.toISOString(), revoke ? 0 : misses, revoke ? 1 : 0, row.domain, row.tenant_id, row.project_id);
    }
    return { checked: domains.length, revoked };
  }

  createMailbox({ tenantId, projectId, address, apiKey }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'manage');
    if (!owner || (tenantId && owner.tenant_id !== tenantId) || (projectId && owner.project_id !== projectId)) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    address = validateAddress(address, 'address').toLowerCase();
    const id = randomUUID();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.#requireVerifiedDomain(owner, address, 'mailbox');
      this.#assertRoom('mailboxes', 'mailboxes', owner);
      this.db.prepare('INSERT INTO mailbox_addresses(address) VALUES(?)').run(address);
      this.db.prepare('INSERT INTO mailboxes(id,tenant_id,project_id,address,created_at) VALUES(?,?,?,?,?)').run(id, owner.tenant_id, owner.project_id, address, now());
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) {
        throw Object.assign(new Error('mailbox address is already registered'), { statusCode: 409 });
      }
      if (error.statusCode) throw error;
      throw error;
    }
    return { id, tenantId: owner.tenant_id, projectId: owner.project_id, address };
  }

  listMailboxes({ apiKey, limit = 50, before } = {}) {
    this.#assertOpen();
    const page = cursor(before);
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare(`SELECT id,tenant_id AS tenantId,project_id AS projectId,address,created_at AS createdAt FROM mailboxes WHERE tenant_id=? AND project_id=? ${page.sql('created_at')} ORDER BY created_at DESC LIMIT ?`)
      .all(owner.tenant_id, owner.project_id, ...page.args, limit);
  }

  createAlias({ apiKey, mailboxId, address }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'manage');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    address = validateAddress(address, 'address').toLowerCase();
    const mailbox = this.db.prepare('SELECT id FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id);
    if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
    const alias = { id: randomUUID(), tenantId: owner.tenant_id, projectId: owner.project_id, mailboxId, address };
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.#requireVerifiedDomain(owner, address, 'alias');
      this.#assertRoom('mailbox_aliases', 'aliases', owner);
      this.db.prepare('INSERT INTO mailbox_addresses(address) VALUES(?)').run(address);
      this.db.prepare('INSERT INTO mailbox_aliases(id,tenant_id,project_id,mailbox_id,address,created_at) VALUES(?,?,?,?,?,?)')
        .run(alias.id, alias.tenantId, alias.projectId, alias.mailboxId, alias.address, now());
      this.db.exec('COMMIT');
    } catch (error) {
      this.db.exec('ROLLBACK');
      if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) {
        throw Object.assign(new Error('address is already registered'), { statusCode: 409 });
      }
      throw error;
    }
    return alias;
  }

  saveDraft(input) {
    this.#assertOpen();
    const { apiKey, from, to = [], subject = '', text = '', html = '' } = input ?? {};
    const id = input?.id ?? randomUUID();
    const owner = this.#authenticate(apiKey, 'send');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    validateAddress(from, 'from');
    if (!Array.isArray(to) || to.length > 100) throw badRequest('to must be an array of at most 100 addresses');
    to.forEach((address) => validateAddress(address, 'to[]'));
    if (typeof subject !== 'string' || subject.length > 998 || /[\r\n]/.test(subject) || typeof text !== 'string' || typeof html !== 'string') throw badRequest('draft fields are invalid');
    if (Buffer.byteLength(JSON.stringify({ from, to, subject, text, html })) > MAX_MESSAGE_BYTES) throw Object.assign(badRequest('draft exceeds 1 MiB'), { statusCode: 413 });
    const existing = this.db.prepare('SELECT id FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').get(id, owner.tenant_id, owner.project_id);
    if (!existing && input?.id) throw Object.assign(new Error('draft not found'), { statusCode: 404 });
    if (!existing) this.#assertRoom('drafts', 'drafts', owner);
    const timestamp = now();
    if (existing) {
      this.db.prepare('UPDATE drafts SET from_address=?,to_json=?,subject=?,text_body=?,html_body=?,updated_at=? WHERE id=? AND tenant_id=? AND project_id=?')
        .run(from, json(to), subject, this.vault.seal(text, encryptionContext('drafts', id, 'text_body', owner.tenant_id, owner.project_id)),
          this.vault.seal(html, encryptionContext('drafts', id, 'html_body', owner.tenant_id, owner.project_id)), timestamp, id, owner.tenant_id, owner.project_id);
    } else {
      this.db.prepare('INSERT INTO drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
        .run(id, owner.tenant_id, owner.project_id, from, json(to), subject,
          this.vault.seal(text, encryptionContext('drafts', id, 'text_body', owner.tenant_id, owner.project_id)),
          this.vault.seal(html, encryptionContext('drafts', id, 'html_body', owner.tenant_id, owner.project_id)), timestamp, timestamp);
    }
    return this.getDraft({ apiKey, id });
  }

  listDrafts({ apiKey, limit = 50, before } = {}) {
    const page = cursor(before);
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM drafts WHERE tenant_id=? AND project_id=? ${page.sql('updated_at')} ORDER BY updated_at DESC LIMIT ?`)
      .all(owner.tenant_id, owner.project_id, ...page.args, limit).map((row) => ({ ...this.#openBodies(row, 'drafts', row.id, owner.tenant_id, owner.project_id), to: JSON.parse(row.to) }));
  }

  getDraft({ apiKey, id }) {
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const row = this.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM drafts WHERE id=? AND tenant_id=? AND project_id=?')
      .get(id, owner.tenant_id, owner.project_id);
    if (!row) throw Object.assign(new Error('draft not found'), { statusCode: 404 });
    return { ...this.#openBodies(row, 'drafts', row.id, owner.tenant_id, owner.project_id), to: JSON.parse(row.to) };
  }

  sendDraft({ apiKey, id, idempotencyKey }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'send');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (idempotencyKey !== undefined && (typeof idempotencyKey !== 'string' || !idempotencyKey || idempotencyKey.length > 200 || /[\r\n]/.test(idempotencyKey))) {
      throw badRequest('idempotencyKey is invalid');
    }
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const prior = this.db.prepare(`SELECT s.message_id AS id,m.status FROM draft_sends s
        JOIN messages m ON m.id=s.message_id AND m.tenant_id=s.tenant_id AND m.project_id=s.project_id
        WHERE s.tenant_id=? AND s.project_id=? AND s.draft_id=?`).get(owner.tenant_id, owner.project_id, id);
      if (prior) {
        this.db.exec('COMMIT');
        return { id: prior.id, status: prior.status, duplicate: true };
      }
      const draft = this.db.prepare(`SELECT from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
        FROM drafts WHERE id=? AND tenant_id=? AND project_id=?`).get(id, owner.tenant_id, owner.project_id);
      if (!draft) throw Object.assign(new Error('draft not found'), { statusCode: 404 });
      Object.assign(draft, this.#openBodies(draft, 'drafts', id, owner.tenant_id, owner.project_id));
      draft.to = JSON.parse(draft.to);
      if (!draft.to.length || (!draft.text && !draft.html)) throw badRequest('draft requires recipients and a message body before sending');
      const message = validateMessage({ ...draft, idempotencyKey });
      this.#requireVerifiedDomain(owner, message.from, 'sender');
      const payloadHash = createHash('sha256').update(json(message)).digest('hex');
      if (idempotencyKey) {
        const existing = this.db.prepare('SELECT id,status,payload_hash FROM messages WHERE tenant_id=? AND project_id=? AND idempotency_key=?')
          .get(owner.tenant_id, owner.project_id, idempotencyKey);
        if (existing) {
          if (existing.payload_hash !== payloadHash) throw Object.assign(new Error('idempotency key was already used with a different payload'), { statusCode: 409 });
          this.db.prepare('INSERT INTO draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key,created_at) VALUES(?,?,?,?,?,?)')
            .run(owner.tenant_id, owner.project_id, id, existing.id, idempotencyKey, now());
          this.db.prepare('DELETE FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').run(id, owner.tenant_id, owner.project_id);
          this.db.exec('COMMIT');
          return { id: existing.id, status: existing.status, duplicate: true };
        }
      }
      const pending = this.db.prepare("SELECT count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? AND status IN ('queued','processing')")
        .get(owner.tenant_id, owner.project_id).count;
      if (pending >= this.maxPendingJobs) throw Object.assign(new Error('local queue is full'), { statusCode: 503 });
      const messageId = randomUUID();
      const createdAt = now();
      this.db.prepare(`INSERT INTO messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).run(messageId, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject,
        this.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenant_id, owner.project_id)),
        this.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenant_id, owner.project_id)), 'queued', idempotencyKey ?? null, payloadHash, createdAt);
      this.db.prepare(`INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,attempts,completed_at)
        VALUES(?,?,?,?,?,?,?,?,?)`).run(randomUUID(), owner.tenant_id, owner.project_id, messageId, 'queued', createdAt, createdAt, 0, null);
      this.db.prepare('INSERT INTO draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key,created_at) VALUES(?,?,?,?,?,?)')
        .run(owner.tenant_id, owner.project_id, id, messageId, idempotencyKey ?? null, createdAt);
      const removed = this.db.prepare('DELETE FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').run(id, owner.tenant_id, owner.project_id);
      if (removed.changes !== 1) throw new Error('draft changed while it was being sent');
      this.db.exec('COMMIT');
      return { id: messageId, status: 'queued', duplicate: false };
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  saveTemplate({ apiKey, name, subject, text = '', html = '' }) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'manage');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (typeof name !== 'string' || !name.trim() || name.length > 100 || typeof subject !== 'string' || subject.length > 998 || /[\r\n]/.test(subject) || typeof text !== 'string' || typeof html !== 'string' || (!text && !html)) throw badRequest('template fields are invalid');
    const timestamp = now();
    if (!this.db.prepare('SELECT 1 FROM templates WHERE tenant_id=? AND project_id=? AND name=?').get(owner.tenant_id, owner.project_id, name.trim())) {
      this.#assertRoom('templates', 'templates', owner);
    }
    const existing = this.db.prepare('SELECT id FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
      .get(owner.tenant_id, owner.project_id, name.trim());
    const templateId = existing?.id ?? randomUUID();
    this.db.prepare(`INSERT INTO templates(id,tenant_id,project_id,name,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)
      ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,text_body=excluded.text_body,html_body=excluded.html_body,updated_at=excluded.updated_at`)
      .run(templateId, owner.tenant_id, owner.project_id, name.trim(), subject,
        this.vault.seal(text, encryptionContext('templates', templateId, 'text_body', owner.tenant_id, owner.project_id)),
        this.vault.seal(html, encryptionContext('templates', templateId, 'html_body', owner.tenant_id, owner.project_id)), timestamp, timestamp);
    return this.#openBodies(this.db.prepare('SELECT id,name,subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
      .get(owner.tenant_id, owner.project_id, name.trim()), 'templates', templateId, owner.tenant_id, owner.project_id);
  }

  renderTemplate({ apiKey, name, variables = {} }) {
    const owner = this.#authenticate(apiKey, 'send');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!variables || typeof variables !== 'object' || Array.isArray(variables)) throw badRequest('variables must be an object');
    const stored = this.db.prepare('SELECT id,subject,text_body AS text,html_body AS html FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
      .get(owner.tenant_id, owner.project_id, name);
    if (!stored) throw Object.assign(new Error('template not found'), { statusCode: 404 });
    const template = this.#openBodies(stored, 'templates', stored.id, owner.tenant_id, owner.project_id);
    let renderedBytes = 0;
    const interpolate = (value, escape) => value.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_, key) => {
      const raw = key.split('.').reduce((object, part) => object && Object.hasOwn(Object(object), part) ? object[part] : undefined, variables);
      const text = raw == null ? '' : String(raw);
      const replacement = escape ? text.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char])) : text;
      renderedBytes += Buffer.byteLength(replacement);
      if (renderedBytes > MAX_MESSAGE_BYTES) throw Object.assign(new Error('rendered template exceeds 1 MiB'), { statusCode: 413 });
      return replacement;
    });
    const subject = interpolate(template.subject, false);
    if (/[\r\n]/.test(subject) || subject.length > 998) throw badRequest('rendered template subject is invalid');
    return { subject, text: interpolate(template.text, false), html: interpolate(template.html, true) };
  }

  send(input) {
    this.#assertOpen();
    const owner = this.#authenticate(input?.apiKey, 'send');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const message = validateMessage(input);
    this.#requireVerifiedDomain(owner, message.from, 'sender');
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
      transaction.run(id, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject,
        this.vault.seal(message.text, encryptionContext('messages', id, 'text_body', owner.tenant_id, owner.project_id)),
        this.vault.seal(message.html, encryptionContext('messages', id, 'html_body', owner.tenant_id, owner.project_id)),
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
      // Leases that expired on the last attempt belong to jobs that keep killing their worker.
      for (const dead of this.db.prepare("SELECT id,message_id FROM jobs WHERE status='processing' AND lease_expires_at<=? AND attempts>=?").all(current, DEFAULT_MAX_ATTEMPTS)) {
        this.db.prepare("UPDATE jobs SET status='failed',last_error_code='lease_expired',lease_owner=NULL,lease_expires_at=NULL,completed_at=? WHERE id=?").run(current, dead.id);
        // Anything that was mid-transmission may have been delivered.
        this.db.prepare(`UPDATE messages SET status=CASE WHEN EXISTS (SELECT 1 FROM delivery_recipients r WHERE r.message_id=messages.id
          AND r.status IN ('sending','delivery_uncertain')) THEN 'delivery_uncertain' ELSE 'failed' END WHERE id=?`).run(dead.message_id);
        this.db.prepare("UPDATE delivery_recipients SET status='delivery_uncertain' WHERE message_id=? AND status='sending'").run(dead.message_id);
      }
      const queued = this.db.prepare(`SELECT id,tenant_id,project_id,message_id,attempts,created_at FROM jobs
        WHERE status='queued' AND available_at<=? ORDER BY created_at,id LIMIT 1`).get(current);
      const expired = this.db.prepare(`SELECT id,tenant_id,project_id,message_id,attempts,created_at FROM jobs
        WHERE status='processing' AND lease_expires_at<=? ORDER BY created_at,id LIMIT 1`).get(current);
      const candidate = !queued ? expired : !expired ? queued :
        (queued.created_at < expired.created_at || (queued.created_at === expired.created_at && queued.id < expired.id) ? queued : expired);
      const job = candidate && this.db.prepare(`SELECT ? AS id,? AS tenant_id,? AS project_id,? AS message_id,? AS attempts,
        m.from_address,m.to_json,m.subject,m.text_body,m.html_body
        FROM messages m WHERE m.id=? AND m.tenant_id=? AND m.project_id=?`).get(
        candidate.id, candidate.tenant_id, candidate.project_id, candidate.message_id, candidate.attempts,
        candidate.message_id, candidate.tenant_id, candidate.project_id);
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
        message: { from: job.from_address, to: JSON.parse(job.to_json), subject: job.subject,
          text: this.vault.open(job.text_body, encryptionContext('messages', job.message_id, 'text_body', job.tenant_id, job.project_id)),
          html: this.vault.open(job.html_body, encryptionContext('messages', job.message_id, 'html_body', job.tenant_id, job.project_id)) },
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
      const job = this.db.prepare(`SELECT jobs.id AS job_id,jobs.tenant_id,jobs.project_id,jobs.message_id,messages.to_json,
        messages.from_address,messages.subject,messages.text_body,messages.html_body FROM jobs
        JOIN messages ON messages.id=jobs.message_id AND messages.tenant_id=jobs.tenant_id AND messages.project_id=jobs.project_id
        WHERE jobs.id=? AND jobs.status='processing' AND jobs.lease_owner=? AND jobs.lease_expires_at>?`).get(jobId, workerId, current);
      if (!job) {
        this.db.exec('ROLLBACK');
        return false;
      }
      if (deliveryStatus === 'captured_local') {
        this.db.prepare('INSERT OR IGNORE INTO local_captures(id,tenant_id,project_id,message_id,to_json,created_at) VALUES(?,?,?,?,?,?)')
          .run(randomUUID(), job.tenant_id, job.project_id, job.message_id, job.to_json, current);
        this.#deliverToLocalMailboxes(job, current);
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

  // Local capture reaches the recipients that are mailboxes of the sending project; it never crosses projects.
  #deliverToLocalMailboxes(job, current) {
    const to = JSON.parse(job.to_json);
    const message = { from: job.from_address, to, subject: job.subject,
      text: this.vault.open(job.text_body, encryptionContext('messages', job.message_id, 'text_body', job.tenant_id, job.project_id)),
      html: this.vault.open(job.html_body, encryptionContext('messages', job.message_id, 'html_body', job.tenant_id, job.project_id)) };
    const raw = Buffer.from(createMimeMessage(message, { messageId: job.message_id }));
    const storedMimeBytes = this.vault.sealBytes(raw,
      encryptionContext('inbound_messages', job.message_id, 'raw_mime', job.tenant_id, job.project_id)).length;
    const boxes = new Set();
    for (const recipient of to) {
      const scope = [job.tenant_id, job.project_id, recipient.toLowerCase()];
      const box = this.db.prepare(`SELECT id FROM mailboxes WHERE tenant_id=? AND project_id=? AND lower(address)=?`).get(...scope)
        ?? this.db.prepare(`SELECT mailbox_id AS id FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND lower(address)=?`).get(...scope);
      if (box) boxes.add(box.id);
    }
    for (const mailboxId of boxes) {
      const { used } = this.db.prepare('SELECT coalesce(sum(length(raw_mime)),0) AS used FROM inbound_messages WHERE tenant_id=? AND project_id=?')
        .get(job.tenant_id, job.project_id);
      if (used + storedMimeBytes > this.limits.storedBytes) break;
      const inboundId = randomUUID();
      this.db.prepare(`INSERT INTO inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,raw_mime,created_at,status,auth_results_json,message_id_header,in_reply_to,references_json)
        VALUES(?,?,?,?,?,?,?,?,?,?,'accepted','{}',?,NULL,'[]')`)
        .run(inboundId, job.tenant_id, job.project_id, mailboxId, job.from_address, job.subject,
          this.vault.seal(message.text, encryptionContext('inbound_messages', inboundId, 'text_body', job.tenant_id, job.project_id)),
          this.vault.seal(message.html, encryptionContext('inbound_messages', inboundId, 'html_body', job.tenant_id, job.project_id)),
          this.vault.sealBytes(raw, encryptionContext('inbound_messages', inboundId, 'raw_mime', job.tenant_id, job.project_id)), current, `<${job.message_id}@postry.local>`);
      this.#recordEvent({ tenantId: job.tenant_id, projectId: job.project_id, messageId: job.message_id, type: 'inbound.received', data: { mailboxId, status: 'accepted' } });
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
    const leaseMs = options.leaseMs ?? 30_000;
    const leaseHeartbeat = setInterval(() => {
      try {
        this.db.prepare("UPDATE jobs SET lease_expires_at=? WHERE id=? AND status='processing' AND lease_owner=?")
          .run(new Date(Date.now() + leaseMs).toISOString(), job.id, job.workerId);
      } catch { /* shutdown owns an in-flight lease until delivery settles */ }
    }, Math.max(10, Math.floor(leaseMs / 3)));
    leaseHeartbeat.unref?.();
    const scope = [job.tenantId, job.projectId, job.messageId];
    const event = (type, data) => this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId,
      type, data: { messageId: job.messageId, ...data } });
    const setRecipient = (recipient, status, code = null, attempted = 1) => this.db.prepare(`UPDATE delivery_recipients SET status=?,response_code=?,attempts=attempts+?,updated_at=?
      WHERE tenant_id=? AND project_id=? AND message_id=? AND recipient=?`).run(status, code, attempted, now(), ...scope, recipient);
    try {
      for (const recipient of job.message.to) {
        this.db.prepare(`INSERT OR IGNORE INTO delivery_recipients(tenant_id,project_id,message_id,recipient,status,response_code,attempts,updated_at)
          VALUES(?,?,?,?,'queued',NULL,0,?)`).run(...scope, recipient, now());
      }
      // A row still marked sending belongs to a worker that died mid-transmission: never resend it blindly.
      const interrupted = this.db.prepare("UPDATE delivery_recipients SET status='delivery_uncertain',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='sending'")
        .run(now(), ...scope);
      if (interrupted.changes) event('delivery.uncertain', { reason: 'worker_interrupted' });
      const recipients = this.db.prepare("SELECT recipient FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued' ORDER BY recipient")
        .all(...scope).map((row) => row.recipient);
      const outcome = await attemptDelivery({
        transport: this.smtpTransport, message: job.message, messageId: job.messageId, reference: this.#reference(job.messageId), recipients,
        markSending: (list) => { for (const recipient of list) setRecipient(recipient, 'sending', null, 0); },
        markAccepted: (recipient) => { setRecipient(recipient, 'accepted', 250); event('delivery.accepted', { recipient, responseCode: 250 }); },
      });
      for (const item of outcome.rejected) {
        setRecipient(item.recipient, item.permanent ? 'bounced' : 'queued', item.code);
        event(item.permanent ? 'delivery.bounced' : 'delivery.deferred', { recipient: item.recipient, responseCode: item.code });
      }
      for (const recipient of outcome.uncertain) {
        setRecipient(recipient, 'delivery_uncertain');
        event('delivery.uncertain', { recipient });
      }
      return this.#settleDelivery(job, outcome);
    } finally {
      clearInterval(leaseHeartbeat);
    }
  }

  #recipientCounts(scope) {
    const rows = this.db.prepare('SELECT status,count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? GROUP BY status').all(...scope);
    const by = Object.fromEntries(rows.map((row) => [row.status, row.count]));
    return { queued: by.queued ?? 0, accepted: (by.accepted ?? 0) + (by.delivered_to_remote ?? 0), bounced: by.bounced ?? 0, uncertain: by.delivery_uncertain ?? 0 };
  }

  #settleDelivery(job, { accepted, rejected, errorCode }) {
    const scope = [job.tenantId, job.projectId, job.messageId];
    const result = (status) => ({ id: job.messageId, status, accepted, rejected, ...(errorCode ? { errorCode } : {}) });
    const current = now();
    const created = this.db.prepare("SELECT created_at FROM jobs WHERE id=? AND status='processing' AND lease_owner=? AND lease_expires_at>?").get(job.id, job.workerId, current);
    if (!created) return result('lease_lost');
    let counts = this.#recipientCounts(scope);
    if (counts.queued) {
      const exhausted = retriesExhausted({ attempts: job.attempts, createdAt: created.created_at,
        maxAttempts: this.smtpTransport.maxAttempts ?? DEFAULT_MAX_ATTEMPTS, retryWindowMs: this.retryWindowMs });
      if (!exhausted) {
        this.db.prepare("UPDATE jobs SET status='queued',available_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=? WHERE id=? AND lease_owner=?")
          .run(new Date(Date.now() + deliveryRetryDelay(this.smtpTransport, job.attempts)).toISOString(), 'smtp_delivery_failure', job.id, job.workerId);
        this.db.prepare("UPDATE messages SET status='queued' WHERE id=? AND tenant_id=? AND project_id=?").run(job.messageId, job.tenantId, job.projectId);
        return result('queued');
      }
      this.db.prepare("UPDATE delivery_recipients SET status='bounced',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued'").run(current, ...scope);
      counts = this.#recipientCounts(scope);
    }
    const status = finalStatus(counts);
    if (status !== 'delivery_uncertain' && counts.accepted) {
      return result(this.completeJob({ jobId: job.id, workerId: job.workerId, deliveryStatus: status }) ? status : 'lease_lost');
    }
    const uncertain = status === 'delivery_uncertain';
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare('UPDATE jobs SET status=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=? WHERE id=? AND lease_owner=?')
        .run(uncertain ? 'delivery_uncertain' : 'failed', current, uncertain ? 'smtp_delivery_uncertain' : 'smtp_permanent_failure', job.id, job.workerId);
      this.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?').run(status, job.messageId, job.tenantId, job.projectId);
      this.#recordEvent({ tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId,
        type: `message.${status}`, data: { messageId: job.messageId, status, ...(errorCode ? { code: errorCode } : {}) } });
      this.db.exec('COMMIT');
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
    return result(status);
  }

  // Operator decision for a delivery whose outcome the peer never confirmed.
  resolveDelivery({ apiKey, id, action } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'send');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const target = validateResolution(action);
    const scope = [owner.tenant_id, owner.project_id, String(id)];
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const message = this.db.prepare('SELECT status FROM messages WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
      if (!message) throw Object.assign(new Error('message not found'), { statusCode: 404 });
      if (message.status !== 'delivery_uncertain') throw Object.assign(new Error('message has no uncertain delivery'), { statusCode: 409 });
      this.db.prepare("UPDATE delivery_recipients SET status=?,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='delivery_uncertain'")
        .run(target, now(), ...scope);
      const status = action === 'retry' ? 'queued' : finalStatus(this.#recipientCounts(scope));
      if (action === 'retry') {
        this.db.prepare("UPDATE jobs SET status='queued',attempts=0,created_at=?,available_at=?,completed_at=NULL,last_error_code=NULL WHERE tenant_id=? AND project_id=? AND message_id=?")
          .run(now(), now(), ...scope);
      } else {
        this.db.prepare("UPDATE jobs SET status='completed_remote_delivery',completed_at=?,last_error_code=NULL WHERE tenant_id=? AND project_id=? AND message_id=?").run(now(), ...scope);
      }
      this.db.prepare('UPDATE messages SET status=? WHERE tenant_id=? AND project_id=? AND id=?').run(status, ...scope);
      this.#recordEvent({ tenantId: owner.tenant_id, projectId: owner.project_id, messageId: String(id), type: 'delivery.resolved', data: { messageId: String(id), action, status } });
      this.db.exec('COMMIT');
      return { id: String(id), status };
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }

  // Message reference used as Message-ID and DSN envelope id; the suffix proves a report refers to mail we sent.
  #reference(messageId) {
    return messageReference(this.dsnSecret, messageId);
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
          let processed = 0;
          while (!stopped && processed < 50) {
            const result = this.smtpTransport ? await this.deliverNext({ workerId, leaseMs }) : this.processNext({ workerId, leaseMs });
            if (!result) break;
            processed += 1;
            await this.dispatchEvents();
          }
          // After the queue: the first tick must reach it synchronously.
          if (!stopped && Date.now() - this.revalidatedAt >= 60 * 60 * 1000) {
            this.revalidatedAt = Date.now();
            await this.revalidateDomains();
          }
          return processed;
        } catch (error) {
          try { onError({ code: /^[A-Z0-9_]{1,50}$/.test(error.code ?? '') ? error.code : 'worker_error' }); } catch { /* observers must not crash the worker */ }
          return 0;
        }
      })();
      const processed = await inFlight;
      inFlight = null;
      if (!stopped && !this.closed) timer = setTimeout(tick, processed === 50 ? 0 : pollIntervalMs);
    };
    this.workers.add(worker);
    tick();
    return worker;
  }

  queueStats({ apiKey } = {}) {
    this.#assertOpen();
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    return Object.fromEntries(this.db.prepare('SELECT status,count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? GROUP BY status')
      .all(owner.tenant_id, owner.project_id).map((row) => [row.status, row.count]));
  }

  listEvents({ apiKey, limit = 50, before } = {}) {
    this.#assertOpen();
    const page = cursor(before);
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare(`SELECT id,event_type AS type,payload_json AS payload,status,attempts,created_at AS createdAt,delivered_at AS deliveredAt
      FROM delivery_events WHERE tenant_id=? AND project_id=? ${page.sql('created_at')} ORDER BY created_at DESC LIMIT ?`)
      .all(owner.tenant_id, owner.project_id, ...page.args, limit).map((row) => {
        const payload = JSON.parse(row.payload);
        return { ...row, payload, data: payload.data };
      });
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
      const ok = await postWebhook(this.webhook, event.id, event.payload_json);
      const attempts = event.attempts + 1;
      if (ok) {
        this.db.prepare("UPDATE delivery_events SET status='sent',attempts=?,delivered_at=? WHERE id=? AND status='queued'")
          .run(attempts, now(), event.id);
        delivered += 1;
      } else {
        const exhausted = attempts >= (this.webhook.maxAttempts ?? 5);
        const delay = webhookRetryDelay(attempts);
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
    if (!report || !matchesReference(this.dsnSecret, report)) return;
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

  listMailboxMessages({ apiKey, mailboxId, limit = 50, before } = {}) {
    this.#assertOpen();
    const page = cursor(before);
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    const mailbox = this.db.prepare('SELECT id FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id);
    if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
    return this.db.prepare(`SELECT id,envelope_from AS "from",subject,text_body AS text,html_body AS html,status,message_id_header AS messageId,in_reply_to AS inReplyTo,references_json AS referencesJson,auth_results_json AS authResultsJson,created_at AS createdAt FROM inbound_messages WHERE mailbox_id=? AND tenant_id=? AND project_id=? ${page.sql('created_at')} ORDER BY created_at DESC LIMIT ?`)
      .all(mailboxId, owner.tenant_id, owner.project_id, ...page.args, limit)
      .map((row) => ({ ...this.#openBodies(row, 'inbound_messages', row.id, owner.tenant_id, owner.project_id), references: JSON.parse(row.referencesJson), authResults: JSON.parse(row.authResultsJson), referencesJson: undefined, authResultsJson: undefined }));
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

  listMessages({ apiKey, limit = 50, before } = {}) {
    this.#assertOpen();
    const page = cursor(before);
    const owner = this.#authenticate(apiKey, 'read');
    if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw badRequest('limit must be an integer from 1 to 100');
    return this.db.prepare(`SELECT id,from_address AS "from",to_json AS "to",subject,status,created_at AS createdAt FROM messages WHERE tenant_id=? AND project_id=? ${page.sql('created_at')} ORDER BY created_at DESC LIMIT ?`)
      .all(owner.tenant_id, owner.project_id, ...page.args, limit).map((row) => ({ ...row, to: JSON.parse(row.to) }));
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
        const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw badRequest('request body must be a JSON object');
        return value;
      };
      const apiKey = (req.headers.authorization ?? '').startsWith('Bearer ')
        ? req.headers.authorization.slice(7) : undefined;
      const handle = async (operation, successStatus = 200) => {
        try { return sendJson(successStatus, await operation()); }
        catch (error) {
          const status = error.statusCode ?? (error instanceof SyntaxError || error instanceof URIError ? 400 : 500);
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
      // Writes are authenticated before any body is read.
      if (req.method !== 'GET' && req.url?.startsWith('/api/v1/') && !this.#authenticate(apiKey)) {
        return sendJson(401, { error: { code: 'unauthorized', message: 'unauthorized' }, requestId });
      }
      const resolveRoute = req.url?.match(/^\/api\/v1\/messages\/([^/?]+)\/resolve$/);
      if (req.method === 'POST' && resolveRoute) {
        return handle(async () => this.resolveDelivery({ apiKey, id: decodeURIComponent(resolveRoute[1]), action: (await readJson(1024)).action }));
      }
      if (req.method === 'POST' && req.url === '/api/v1/purge') return handle(async () => this.purge({ apiKey, before: (await readJson(1024)).before }));
      const deleteRoute = req.method === 'DELETE' && req.url?.match(/^\/api\/v1\/(mailboxes|aliases|domains|drafts|templates)\/([^/?]+)$/);
      if (deleteRoute) {
        return handle(() => {
          const [, kind, raw] = deleteRoute;
          const value = decodeURIComponent(raw);
          if (kind === 'domains') return this.deleteDomain({ apiKey, domain: value });
          if (kind === 'templates') return this.deleteTemplate({ apiKey, name: value });
          if (kind === 'drafts') return this.deleteDraft({ apiKey, id: value });
          return kind === 'aliases' ? this.deleteAlias({ apiKey, id: value }) : this.deleteMailbox({ apiKey, id: value });
        });
      }
      if (req.method === 'GET' && req.url === '/api/v1/domains') return handle(() => ({ data: this.listDomains({ apiKey }) }));
      if (req.method === 'POST' && req.url === '/api/v1/domains') {
        return handle(async () => this.createDomain({ ...(await readJson()), apiKey }), 201);
      }
      const verifyDomainRoute = req.url?.match(/^\/api\/v1\/domains\/([^/?]+)\/verify$/);
      if (req.method === 'POST' && verifyDomainRoute) {
        return handle(() => this.verifyDomain({ apiKey, domain: decodeURIComponent(verifyDomainRoute[1]) }));
      }
      if (req.method === 'GET' && /^\/api\/v1\/mailboxes(?:\?|$)/.test(req.url ?? '')) {
        return handle(() => {
          const url = new URL(req.url, 'http://127.0.0.1');
          return { data: this.listMailboxes({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50), before: url.searchParams.get('before') ?? undefined }) };
        });
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/drafts')) {
        return handle(() => {
          const url = new URL(req.url, 'http://127.0.0.1');
          return { data: this.listDrafts({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50), before: url.searchParams.get('before') ?? undefined }) };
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
          return { data: this.listThreads({ apiKey, mailboxId: decodeURIComponent(threadsRoute[1]), limit: Number(url.searchParams.get('limit') ?? 50), before: url.searchParams.get('before') ?? undefined }) };
        });
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/queue')) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          return sendJson(200, { data: this.queueStats({ apiKey }) });
        } catch (error) {
          const status = error.statusCode ?? (error instanceof URIError ? 400 : 500);
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      if (req.method === 'GET' && req.url?.startsWith('/api/v1/events')) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const url = new URL(req.url, 'http://127.0.0.1');
          return sendJson(200, { data: this.listEvents({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50), before: url.searchParams.get('before') ?? undefined }) });
        } catch (error) {
          const status = error.statusCode ?? (error instanceof URIError ? 400 : 500);
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      const mailboxRoute = req.url?.match(/^\/api\/v1\/mailboxes\/([^/]+)\/messages(?:\?(.*))?$/);
      if (req.method === 'GET' && mailboxRoute) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const url = new URL(req.url, 'http://127.0.0.1');
          return sendJson(200, { data: this.listMailboxMessages({ apiKey, mailboxId: decodeURIComponent(mailboxRoute[1]), limit: Number(url.searchParams.get('limit') ?? 50), before: url.searchParams.get('before') ?? undefined }) });
        } catch (error) {
          const status = error.statusCode ?? (error instanceof URIError ? 400 : 500);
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
          const input = await readJson();
          const result = this.send({ ...input, apiKey, idempotencyKey: req.headers['idempotency-key'] ?? input.idempotencyKey });
          return sendJson(result.duplicate ? 200 : 202, result);
        } catch (error) {
          const status = error.statusCode ?? (error instanceof SyntaxError ? 400 : 500);
          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : status === 413 ? 'payload_too_large' : 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId });
        }
      }
      if (req.method === 'GET' && /^\/api\/v1\/messages(?:\?|$)/.test(req.url ?? '')) {
        try {
          const auth = req.headers.authorization ?? '';
          const apiKey = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
          const url = new URL(req.url, 'http://127.0.0.1');
          return sendJson(200, { data: this.listMessages({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50), before: url.searchParams.get('before') ?? undefined }) });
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

  listenSmtp({ host = '127.0.0.1', port = 0, maxMessageBytes = MAX_MESSAGE_BYTES, maxMessagesPerMinutePerIp = 100, maxConnectionsPerIp = 25, key, cert, requireTls = false, domainAuth = {}, onError = () => {} } = {}) {
    this.#assertOpen();
    const loopback = ['127.0.0.1', '::1', 'localhost'].includes(host);
    if (!loopback && !this.allowPublicSmtp) throw new Error('public SMTP listener requires allowPublicSmtp: true');
    if (!loopback && (!key || !cert || !domainAuth.verifySpf || !domainAuth.verifyDmarc)) {
      throw new Error('public SMTP listener requires TLS and SPF/DMARC validation');
    }
    if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024 || maxMessageBytes > 10 * 1024 * 1024) throw badRequest('maxMessageBytes must be from 1024 to 10485760');
    if (!Number.isInteger(maxMessagesPerMinutePerIp) || maxMessagesPerMinutePerIp < 1 || maxMessagesPerMinutePerIp > 10000) throw badRequest('maxMessagesPerMinutePerIp is invalid');
    if ((key && !cert) || (!key && cert)) throw badRequest('SMTP TLS requires both key and cert');
    const connections = connectionLimiter(maxConnectionsPerIp);
    const smtp = new SMTPServer({
      name: 'localhost',
      ...(key && cert ? { key, cert } : {}),
      secure: false,
      authOptional: true,
      disabledCommands: ['AUTH'],
      hideSTARTTLS: !key || !cert,
      size: maxMessageBytes,
      maxClients: 100,
      maxRecipients: 100,
      disableReverseLookup: true,
      logger: false,
      onConnect: (session, callback) => {
        if (!this.allowPublicSmtp && !['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(session.remoteAddress)) {
          return callback(Object.assign(new Error('local receiver only'), { responseCode: 554 }));
        }
        if (!connections.admit(session)) return callback(Object.assign(new Error('too many connections from this address'), { responseCode: 421 }));
        callback();
      },
      onClose: (session) => connections.release(session),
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
        const rateKey = session.remoteAddress ?? 'unknown';
        const time = Date.now();
        let count;
        this.db.exec('BEGIN IMMEDIATE');
        try {
          const previous = this.db.prepare('SELECT window_start,count FROM smtp_rate_limits WHERE scope=?').get(rateKey);
          const windowStart = previous && time - previous.window_start < 60_000 ? previous.window_start : time;
          count = windowStart === previous?.window_start ? previous.count + 1 : 1;
          this.db.prepare(`INSERT INTO smtp_rate_limits(scope,window_start,count) VALUES(?,?,?)
            ON CONFLICT(scope) DO UPDATE SET window_start=excluded.window_start,count=excluded.count`).run(rateKey, windowStart, count);
          if (count === 1) this.db.prepare('DELETE FROM smtp_rate_limits WHERE window_start<?').run(time - 60_000);
          this.db.exec('COMMIT');
        } catch (error) { this.db.exec('ROLLBACK'); return callback(Object.assign(new Error('rate limit storage unavailable'), { responseCode: 451 })); }
        if (count > maxMessagesPerMinutePerIp) return callback(Object.assign(new Error('source message rate exceeded'), { responseCode: 421 }));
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
            const headerBoundary = raw.indexOf(Buffer.from('\r\n\r\n'));
            const headerBlock = raw.subarray(0, headerBoundary < 0 ? raw.length : headerBoundary).toString('latin1');
            const fromHeaderCount = (headerBlock.match(/^from\s*:/gim) ?? []).length;
            const parsedFrom = parsed.from?.value;
            const fromMailbox = parsedFrom?.length === 1 ? parsedFrom[0]?.address : undefined;
            if (domainAuth.verifyDmarc && (fromHeaderCount !== 1 || parsedFrom?.length !== 1 ||
                typeof fromMailbox !== 'string' || !/^[^\s<>@]+@[^\s<>@]+$/.test(fromMailbox))) {
              return finish(Object.assign(new Error('message must contain exactly one From mailbox for DMARC'), { responseCode: 550 }));
            }
            if (domainAuth.verifyDmarc && fromDomain) {
              authResults.dkim = [await verifyDkim(raw, { resolveTxt: domainAuth.resolver?.resolveTxt })];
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
                const inboundId = randomUUID();
                const storedMimeBytes = this.vault.sealBytes(raw,
                  encryptionContext('inbound_messages', inboundId, 'raw_mime', mailbox.tenant_id, mailbox.project_id)).length;
                const { used } = this.db.prepare('SELECT coalesce(sum(length(raw_mime)),0) AS used FROM inbound_messages WHERE tenant_id=? AND project_id=?')
                  .get(mailbox.tenant_id, mailbox.project_id);
                if (used + storedMimeBytes > this.limits.storedBytes) throw Object.assign(new Error('mailbox storage is full'), { responseCode: 452 });
                store.run(inboundId, mailbox.tenant_id, mailbox.project_id, mailbox.id, session.envelope.mailFrom?.address ?? null,
                  parsed.subject ?? '',
                  this.vault.seal(parsed.text ?? '', encryptionContext('inbound_messages', inboundId, 'text_body', mailbox.tenant_id, mailbox.project_id)),
                  this.vault.seal(typeof parsed.html === 'string' ? parsed.html : '', encryptionContext('inbound_messages', inboundId, 'html_body', mailbox.tenant_id, mailbox.project_id)),
                  this.vault.sealBytes(raw, encryptionContext('inbound_messages', inboundId, 'raw_mime', mailbox.tenant_id, mailbox.project_id)), now(), status, JSON.stringify(authResults),
                  parsed.messageId ?? null, parsed.inReplyTo ?? null,
                  JSON.stringify(Array.isArray(parsed.references) ? parsed.references : (String(parsed.references ?? '').match(/<[^>]+>/g) ?? [])));
                if (!session.envelope.mailFrom?.address) this.#applyDsn(parseDeliveryStatusReport(raw.toString('utf8')), mailbox.tenant_id, mailbox.project_id);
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
    // Written inside a private directory so the copy is never readable by others, then linked without overwriting.
    const staging = mkdtempSync(join(dirname(target), '.backup-'));
    const partial = join(staging, 'copy.sqlite');
    try {
      this.db.exec(`VACUUM INTO '${partial.replaceAll("'", "''")}'`);
      chmodSync(partial, 0o600);
      linkSync(partial, target);
    } finally {
      if (existsSync(partial)) unlinkSync(partial);
      rmdirSync(staging);
    }
    return { path: target, sha256: await fileSha256(target), sizeBytes: statSync(target).size };
  }

  async close() {
    if (this.closed) return;
    await Promise.all([...this.workers].map((worker) => worker.close()));
    this.closed = true;
    await Promise.all([...this.listeners].map((listenerClose) => listenerClose()));
    this.listeners.clear();
    this.db.close();
  }
}
