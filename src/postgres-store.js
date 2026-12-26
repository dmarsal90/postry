import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { resolveTxt } from 'node:dns/promises';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { Pool } from 'pg';
import { SMTPServer } from 'smtp-server';
import { simpleParser } from 'mailparser';
import { sendDirectSmtp, sendSmtp } from './smtp-transport.js';
import { createMimeMessage } from './mime.js';
import { PostgresQueue } from './postgres-queue.js';
import { normalizeMailDomain, domainOfAddress, domainVerificationRecord } from './domain-verification.js';

const timestamp = () => new Date().toISOString();
const keyDigest = (secret) => createHash('sha256').update(secret).digest('hex');
const invalid = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode });
const MAX_API_BODY_BYTES = 1024 * 1024 + 8192;
const deliveryRetryDelay = (transport, attempts) => {
  if (transport.retryDelayMs === 0) return 0;
  const base = transport.retryDelayMs ?? 30_000;
  const delay = Math.min(6 * 60 * 60 * 1000, base * (2 ** Math.min(Math.max(0, attempts - 1), 20)));
  return Math.round(delay * (0.8 + Math.random() * 0.4));
};
const DASHBOARD_FILES = new Map([
  ['/dashboard', ['../dashboard/index.html', 'text/html; charset=utf-8']],
  ['/dashboard.js', ['../dashboard/dashboard.js', 'text/javascript; charset=utf-8']],
  ['/dashboard.css', ['../dashboard/dashboard.css', 'text/css; charset=utf-8']],
]);

function address(value, field) {
  if (typeof value !== 'string' || value.length > 320 || !/^[^\s<>@]+@[^\s<>@]+$/.test(value)) throw invalid(`${field} must be a valid email address`);
  return value.toLowerCase();
}

function messagePayload(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw invalid('message must be an object');
  const from = address(input.from, 'from');
  if (!Array.isArray(input.to) || input.to.length < 1 || input.to.length > 100) throw invalid('to must contain 1 to 100 addresses');
  const to = input.to.map((recipient) => address(recipient, 'to[]'));
  if (typeof input.subject !== 'string' || input.subject.length > 998 || /[\r\n]/.test(input.subject)) throw invalid('subject is invalid');
  const text = input.text ?? '';
  const html = input.html ?? '';
  if (typeof text !== 'string' || typeof html !== 'string' || (!text && !html)) throw invalid('text or html is required');
  const message = { from, to, subject: input.subject, text, html };
  if (Buffer.byteLength(JSON.stringify(message)) > 1024 * 1024) throw invalid('message exceeds 1 MiB', 413);
  const idempotencyKey = input.idempotencyKey ?? null;
  if (idempotencyKey !== null && (typeof idempotencyKey !== 'string' || !idempotencyKey || idempotencyKey.length > 200 || /[\r\n]/.test(idempotencyKey))) {
    throw invalid('idempotencyKey is invalid');
  }
  return { ...message, idempotencyKey };
}

export class PostgresStore {
  constructor({ connectionString, pool, maxPendingJobs = 1000, maxAttempts = 100, smtpTransport = null, domainResolver = { resolveTxt }, retryWindowMs = 72 * 60 * 60 * 1000 } = {}) {
    if (!pool && (typeof connectionString !== 'string' || !connectionString)) throw new TypeError('connectionString or pool is required');
    if (!Number.isInteger(maxPendingJobs) || maxPendingJobs < 1 || maxPendingJobs > 100_000) throw new RangeError('maxPendingJobs must be from 1 to 100000');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) throw new RangeError('maxAttempts must be from 1 to 100');
    if (!Number.isInteger(retryWindowMs) || retryWindowMs < 60_000 || retryWindowMs > 30 * 24 * 60 * 60 * 1000) throw new RangeError('retryWindowMs must be from 60000 to 2592000000');
    this.pool = pool ?? new Pool({ connectionString, max: 10, application_name: 'postry-store' });
    this.ownsPool = !pool;
    this.onPoolError = () => {};
    this.pool.on('error', this.onPoolError);
    this.pool.on('connect', (client) => client.on('error', this.onPoolError));
    this.maxPendingJobs = maxPendingJobs;
    this.maxAttempts = maxAttempts;
    this.retryWindowMs = retryWindowMs;
    this.queue = new PostgresQueue({ pool: this.pool, maxAttempts });
    this.listeners = new Set();
    this.workers = new Set();
    if (smtpTransport !== null && (!smtpTransport || (!smtpTransport.direct && typeof smtpTransport.host !== 'string'))) {
      throw new TypeError('smtpTransport.host is required unless direct MX delivery is enabled');
    }
    this.smtpTransport = smtpTransport;
    this.domainResolver = domainResolver;
  }

  async migrate() {
    await this.pool.query(`CREATE TABLE IF NOT EXISTS postry_tenants (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp());
      CREATE TABLE IF NOT EXISTS postry_projects (
        id TEXT NOT NULL, tenant_id TEXT NOT NULL, name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id) REFERENCES postry_tenants(id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_api_keys (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL, digest CHAR(64) NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), revoked_at TIMESTAMPTZ, expires_at TIMESTAMPTZ,
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_verified_domains (
        domain TEXT NOT NULL, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, verification_digest CHAR(64) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), verified_at TIMESTAMPTZ,
        PRIMARY KEY(domain,tenant_id,project_id),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_mailboxes (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      ALTER TABLE postry_api_keys ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
      DO $$ BEGIN
        IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='postry_verified_domains'::regclass AND contype='p'
          AND pg_get_constraintdef(oid)='PRIMARY KEY (domain)') THEN
          ALTER TABLE postry_verified_domains DROP CONSTRAINT postry_verified_domains_pkey;
          ALTER TABLE postry_verified_domains ADD PRIMARY KEY(domain,tenant_id,project_id);
        END IF;
      END $$;
      CREATE UNIQUE INDEX IF NOT EXISTS postry_verified_domain_owner ON postry_verified_domains(domain) WHERE verified_at IS NOT NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS postry_mailboxes_address_unique ON postry_mailboxes(lower(address));
      CREATE UNIQUE INDEX IF NOT EXISTS postry_mailboxes_scope_id ON postry_mailboxes(tenant_id,project_id,id);
      CREATE TABLE IF NOT EXISTS postry_mailbox_aliases (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, address TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        FOREIGN KEY(tenant_id,project_id,mailbox_id) REFERENCES postry_mailboxes(tenant_id,project_id,id) ON DELETE CASCADE);
      CREATE UNIQUE INDEX IF NOT EXISTS postry_mailbox_alias_address_unique ON postry_mailbox_aliases(lower(address));
      CREATE TABLE IF NOT EXISTS postry_mailbox_addresses (address TEXT PRIMARY KEY);
      CREATE TABLE IF NOT EXISTS postry_drafts (
        id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL, to_json JSONB NOT NULL,
        subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE INDEX IF NOT EXISTS postry_drafts_scope_updated ON postry_drafts(tenant_id,project_id,updated_at DESC);
      CREATE TABLE IF NOT EXISTS postry_templates (
        id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL, subject TEXT NOT NULL,
        text_body TEXT NOT NULL, html_body TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), UNIQUE(tenant_id,project_id,name),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_messages (
        id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, from_address TEXT NOT NULL,
        to_json JSONB NOT NULL, subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL,
        status TEXT NOT NULL, idempotency_key TEXT, payload_hash CHAR(64) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        UNIQUE(tenant_id,project_id,id), UNIQUE(tenant_id,project_id,idempotency_key),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE INDEX IF NOT EXISTS postry_messages_scope_created ON postry_messages(tenant_id,project_id,created_at DESC);
      CREATE TABLE IF NOT EXISTS postry_jobs (
        id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, payload JSONB NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('queued','processing','completed','failed')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        attempts INTEGER NOT NULL DEFAULT 0, lease_owner TEXT, lease_expires_at TIMESTAMPTZ, last_error_code TEXT, completed_at TIMESTAMPTZ,
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_draft_sends (
        tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, draft_id UUID NOT NULL, message_id UUID NOT NULL,
        idempotency_key TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY(tenant_id,project_id,draft_id), UNIQUE(tenant_id,project_id,idempotency_key),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE,
        FOREIGN KEY(tenant_id,project_id,message_id) REFERENCES postry_messages(tenant_id,project_id,id) ON DELETE CASCADE);
      CREATE INDEX IF NOT EXISTS postry_jobs_claim_idx ON postry_jobs(status,available_at,created_at);
      CREATE INDEX IF NOT EXISTS postry_jobs_scope_idx ON postry_jobs(tenant_id,project_id,status);
      CREATE TABLE IF NOT EXISTS postry_delivery_recipients (
        tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id UUID NOT NULL, recipient TEXT NOT NULL,
        status TEXT NOT NULL, response_code INTEGER, attempts INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY(tenant_id,project_id,message_id,recipient),
        FOREIGN KEY(tenant_id,project_id,message_id) REFERENCES postry_messages(tenant_id,project_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_inbound_messages (
        id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, mailbox_id TEXT NOT NULL, envelope_from TEXT,
        subject TEXT NOT NULL, text_body TEXT NOT NULL, html_body TEXT NOT NULL, raw_mime BYTEA NOT NULL, status TEXT NOT NULL,
        auth_results JSONB NOT NULL DEFAULT '{}'::jsonb, message_id_header TEXT, in_reply_to TEXT, references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        FOREIGN KEY(tenant_id,project_id,mailbox_id) REFERENCES postry_mailboxes(tenant_id,project_id,id) ON DELETE CASCADE);
      CREATE INDEX IF NOT EXISTS postry_inbound_scope_created ON postry_inbound_messages(tenant_id,project_id,mailbox_id,created_at DESC);
      CREATE TABLE IF NOT EXISTS postry_events (
        id UUID PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, message_id UUID,
        event_type TEXT NOT NULL, payload JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);`);
    const duplicates = await this.pool.query(`SELECT lower(address) AS address, count(*) AS count FROM (
      SELECT address FROM postry_mailboxes UNION ALL SELECT address FROM postry_mailbox_aliases
    ) registered GROUP BY lower(address) HAVING count(*) > 1`);
    if (duplicates.rowCount) throw new Error('mailbox address migration found duplicate mailbox or alias addresses');
    await this.pool.query(`INSERT INTO postry_mailbox_addresses(address)
      SELECT lower(address) FROM postry_mailboxes UNION SELECT lower(address) FROM postry_mailbox_aliases
      ON CONFLICT DO NOTHING`);
    return true;
  }

  async createTenant({ id = randomUUID(), name }) {
    if (typeof name !== 'string' || !name.trim() || name.length > 200) throw invalid('name is required and must be at most 200 characters');
    const result = await this.pool.query('INSERT INTO postry_tenants(id,name) VALUES($1,$2) RETURNING id,name,created_at AS "createdAt"', [id, name.trim()]);
    return result.rows[0];
  }

  async createProject({ tenantId, id = randomUUID(), name }) {
    if (typeof tenantId !== 'string' || !tenantId) throw invalid('tenantId is required');
    if (typeof name !== 'string' || !name.trim() || name.length > 200) throw invalid('name is required and must be at most 200 characters');
    const result = await this.pool.query('INSERT INTO postry_projects(id,tenant_id,name) VALUES($1,$2,$3) RETURNING id,tenant_id AS "tenantId",name', [id, tenantId, name.trim()]);
    return result.rows[0];
  }

  async createApiKey({ tenantId, projectId, name, expiresAt = null }) {
    if (typeof name !== 'string' || !name.trim() || name.length > 100) throw invalid('name is required and must be at most 100 characters');
    if (expiresAt !== null && !Number.isFinite(Date.parse(expiresAt))) throw invalid('expiresAt must be a valid date');
    const secret = `ptry_${randomBytes(32).toString('base64url')}`;
    const result = await this.pool.query(`INSERT INTO postry_api_keys(id,tenant_id,project_id,name,digest,expires_at)
      VALUES($1,$2,$3,$4,$5,$6) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",name,created_at AS "createdAt",expires_at AS "expiresAt"`,
    [randomUUID(), tenantId, projectId, name.trim(), keyDigest(secret), expiresAt]);
    return { ...result.rows[0], secret };
  }

  async #authenticate(apiKey) {
    if (typeof apiKey !== 'string' || apiKey.length < 20 || apiKey.length > 256) return null;
    const result = await this.pool.query(`SELECT tenant_id AS "tenantId",project_id AS "projectId" FROM postry_api_keys
      WHERE digest=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())`, [keyDigest(apiKey)]);
    return result.rows[0] ?? null;
  }

  async createDomain({ apiKey, domain }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const normalized = normalizeMailDomain(domain);
    const token = randomBytes(32).toString('base64url');
    try {
      await this.pool.query(`INSERT INTO postry_verified_domains(domain,tenant_id,project_id,verification_digest)
        VALUES($1,$2,$3,$4)`, [normalized, owner.tenantId, owner.projectId, keyDigest(token)]);
    } catch (error) {
      if (error.code === '23505') throw invalid('domain verification is already pending for this project', 409);
      throw error;
    }
    return { domain: normalized, verified: false, verificationRecord: domainVerificationRecord(normalized, token) };
  }

  async verifyDomain({ apiKey, domain, resolver = this.domainResolver } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const normalized = normalizeMailDomain(domain);
    const result = await this.pool.query(`SELECT verification_digest,verified_at AS "verifiedAt" FROM postry_verified_domains
      WHERE domain=$1 AND tenant_id=$2 AND project_id=$3`, [normalized, owner.tenantId, owner.projectId]);
    if (!result.rowCount) throw invalid('domain not found', 404);
    if (result.rows[0].verifiedAt) return { domain: normalized, verified: true, verifiedAt: result.rows[0].verifiedAt };
    let txt;
    try { txt = await resolver.resolveTxt(`_postry-verification.${normalized}`); }
    catch (error) {
      if (['ENODATA', 'ENOTFOUND'].includes(error.code)) throw invalid('domain verification TXT record not found', 403);
      throw invalid('domain verification DNS lookup failed', 503);
    }
    const values = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
    const match = values.find((value) => value.startsWith('postry-verification='));
    const supplied = match ? keyDigest(match.slice('postry-verification='.length)) : null;
    const expected = result.rows[0].verification_digest;
    if (!supplied || supplied.length !== expected.length || !timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
      throw invalid('domain verification TXT value does not match', 403);
    }
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const locked = await client.query(`SELECT verified_at AS "verifiedAt" FROM postry_verified_domains
        WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE`, [normalized, owner.tenantId, owner.projectId]);
      if (!locked.rowCount) throw invalid('domain not found', 404);
      if (locked.rows[0].verifiedAt) { await client.query('COMMIT'); return { domain: normalized, verified: true, verifiedAt: locked.rows[0].verifiedAt }; }
      const competitor = await client.query(`SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND verified_at IS NOT NULL
        AND (tenant_id<>$2 OR project_id<>$3)`, [normalized, owner.tenantId, owner.projectId]);
      if (competitor.rowCount) throw invalid('domain is already verified by another project', 409);
      const verified = await client.query(`UPDATE postry_verified_domains SET verified_at=clock_timestamp()
        WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 AND verified_at IS NULL RETURNING verified_at AS "verifiedAt"`,
      [normalized, owner.tenantId, owner.projectId]);
      await client.query('COMMIT');
      return { domain: normalized, verified: true, verifiedAt: verified.rows[0].verifiedAt };
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505') throw invalid('domain is already verified by another project', 409);
      throw error;
    } finally { client.release(); }
  }

  async listDomains({ apiKey } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const result = await this.pool.query(`SELECT domain,verified_at AS "verifiedAt" FROM postry_verified_domains
      WHERE tenant_id=$1 AND project_id=$2 ORDER BY domain`, [owner.tenantId, owner.projectId]);
    return result.rows.map((row) => ({ ...row, verified: Boolean(row.verifiedAt) }));
  }

  async #requireVerifiedDomain(owner, value, resource, client = this.pool) {
    const domain = domainOfAddress(value);
    const result = await client.query(`SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND tenant_id=$2
      AND project_id=$3 AND verified_at IS NOT NULL`, [domain, owner.tenantId, owner.projectId]);
    if (!result.rowCount) throw invalid(`${resource} domain has not been verified for this project`, 403);
  }

  async #recordEvent({ tenantId, projectId, messageId = null, type, data }) {
    const id = randomUUID();
    const payload = { id, type, createdAt: timestamp(), data };
    await this.pool.query(`INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload)
      VALUES($1,$2,$3,$4,$5,$6::jsonb)`, [id, tenantId, projectId, messageId, type, JSON.stringify(payload)]);
  }

  async revokeApiKey({ tenantId, projectId, keyId }) {
    const result = await this.pool.query(`UPDATE postry_api_keys SET revoked_at=clock_timestamp()
      WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND revoked_at IS NULL`, [keyId, tenantId, projectId]);
    return result.rowCount === 1;
  }

  async createMailbox({ apiKey, address: mailboxAddress }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const mailbox = { id: randomUUID(), tenantId: owner.tenantId, projectId: owner.projectId, address: address(mailboxAddress, 'address') };
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('INSERT INTO postry_mailbox_addresses(address) VALUES($1)', [mailbox.address]);
      await this.#requireVerifiedDomain(owner, mailbox.address, 'mailbox', client);
      const result = await client.query(`INSERT INTO postry_mailboxes(id,tenant_id,project_id,address)
        VALUES($1,$2,$3,$4) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",address`,
      [mailbox.id, mailbox.tenantId, mailbox.projectId, mailbox.address]);
      await client.query('COMMIT');
      return result.rows[0];
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505') throw invalid('mailbox address is already registered', 409);
      throw error;
    } finally { client.release(); }
  }

  async listMailboxes({ apiKey, limit = 50 } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid('limit must be from 1 to 100');
    const result = await this.pool.query(`SELECT id,tenant_id AS "tenantId",project_id AS "projectId",address,created_at AS "createdAt"
      FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at DESC LIMIT $3`,
    [owner.tenantId, owner.projectId, limit]);
    return result.rows;
  }

  async createAlias({ apiKey, mailboxId, address: aliasAddress }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const normalizedAddress = address(aliasAddress, 'address');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('INSERT INTO postry_mailbox_addresses(address) VALUES($1)', [normalizedAddress]);
      await this.#requireVerifiedDomain(owner, normalizedAddress, 'alias', client);
      const result = await client.query(`INSERT INTO postry_mailbox_aliases(id,tenant_id,project_id,mailbox_id,address)
        SELECT $1,$2,$3,id,$4 FROM postry_mailboxes WHERE id=$5 AND tenant_id=$2 AND project_id=$3
        RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",mailbox_id AS "mailboxId",address`,
      [randomUUID(), owner.tenantId, owner.projectId, normalizedAddress, mailboxId]);
      if (!result.rowCount) throw invalid('mailbox not found', 404);
      await client.query('COMMIT');
      return result.rows[0];
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505') throw invalid('address is already registered', 409);
      throw error;
    } finally { client.release(); }
  }

  async saveDraft(input) {
    const owner = await this.#authenticate(input?.apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const id = input.id ?? randomUUID();
    const from = address(input.from, 'from');
    const to = input.to ?? [];
    const subject = input.subject ?? '';
    const text = input.text ?? '';
    const html = input.html ?? '';
    if (!Array.isArray(to) || to.length > 100) throw invalid('to must be an array of at most 100 addresses');
    const recipients = to.map((value) => address(value, 'to[]'));
    if (typeof subject !== 'string' || subject.length > 998 || /[\r\n]/.test(subject) || typeof text !== 'string' || typeof html !== 'string') {
      throw invalid('draft fields are invalid');
    }
    if (Buffer.byteLength(JSON.stringify({ from, to: recipients, subject, text, html })) > 1024 * 1024) throw invalid('draft exceeds 1 MiB', 413);
    const result = await this.pool.query(`INSERT INTO postry_drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body)
      VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8)
      ON CONFLICT(id) DO UPDATE SET from_address=excluded.from_address,to_json=excluded.to_json,subject=excluded.subject,
        text_body=excluded.text_body,html_body=excluded.html_body,updated_at=clock_timestamp()
      WHERE postry_drafts.tenant_id=$2 AND postry_drafts.project_id=$3
      RETURNING id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"`,
    [id, owner.tenantId, owner.projectId, from, JSON.stringify(recipients), subject, text, html]);
    if (!result.rowCount) throw invalid('draft not found', 404);
    return result.rows[0];
  }

  async listDrafts({ apiKey, limit = 50 } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid('limit must be from 1 to 100');
    const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,
      created_at AS "createdAt",updated_at AS "updatedAt" FROM postry_drafts
      WHERE tenant_id=$1 AND project_id=$2 ORDER BY updated_at DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit]);
    return result.rows;
  }

  async sendDraft({ apiKey, id, idempotencyKey }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const client = await this.pool.connect();
    let payloadHash;
    try {
      await client.query('BEGIN');
      const draft = await client.query(`SELECT from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
        FROM postry_drafts WHERE id=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE`, [id, owner.tenantId, owner.projectId]);
      if (!draft.rowCount) {
        const previous = await client.query(`SELECT s.message_id AS id,m.status FROM postry_draft_sends s
          JOIN postry_messages m ON m.id=s.message_id AND m.tenant_id=s.tenant_id AND m.project_id=s.project_id
          WHERE s.draft_id=$1 AND s.tenant_id=$2 AND s.project_id=$3`, [id, owner.tenantId, owner.projectId]);
        if (!previous.rowCount) throw invalid('draft not found', 404);
        await client.query('COMMIT');
        return { id: previous.rows[0].id, status: previous.rows[0].status, duplicate: true };
      }
      const message = messagePayload({ ...draft.rows[0], idempotencyKey });
      payloadHash = createHash('sha256').update(JSON.stringify({ from: message.from, to: message.to,
        subject: message.subject, text: message.text, html: message.html })).digest('hex');
      if (!message.to.length || (!message.text && !message.html)) throw invalid('draft requires recipients and a message body');
      await this.#requireVerifiedDomain(owner, message.from, 'sender', client);
      await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
      const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
        WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
      if (pending.rows[0].count >= this.maxPendingJobs) throw invalid('PostgreSQL queue is full', 503);
      const messageId = randomUUID();
      const jobId = randomUUID();
      const eventId = randomUUID();
      await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash)
        VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued',$9,$10)`,
      [messageId, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject, message.text,
        message.html, message.idempotencyKey, payloadHash]);
      await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status)
        VALUES($1,$2,$3,$4::jsonb,'queued')`, [jobId, owner.tenantId, owner.projectId, JSON.stringify({ messageId })]);
      const event = { id: eventId, type: 'message.queued', createdAt: timestamp(), data: { messageId } };
      await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
        [eventId, owner.tenantId, owner.projectId, messageId, event.type, JSON.stringify(event)]);
      await client.query(`INSERT INTO postry_draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key)
        VALUES($1,$2,$3,$4,$5)`, [owner.tenantId, owner.projectId, id, messageId, message.idempotencyKey]);
      const removed = await client.query('DELETE FROM postry_drafts WHERE id=$1 AND tenant_id=$2 AND project_id=$3',
        [id, owner.tenantId, owner.projectId]);
      if (!removed.rowCount) throw new Error('draft changed while it was being sent');
      await client.query('COMMIT');
      return { id: messageId, status: 'queued', duplicate: false };
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505' && idempotencyKey) {
        const existing = await this.pool.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
          WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, idempotencyKey]);
        if (existing.rowCount && existing.rows[0].payloadHash === payloadHash) {
          return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
        }
        throw invalid('idempotency key was already used', 409);
      }
      throw error;
    } finally { client.release(); }
  }

  async saveTemplate({ apiKey, name, subject, text = '', html = '' }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (typeof name !== 'string' || !name.trim() || name.length > 100 || typeof subject !== 'string' || subject.length > 998 ||
        /[\r\n]/.test(subject) || typeof text !== 'string' || typeof html !== 'string' || (!text && !html)) throw invalid('template fields are invalid');
    const result = await this.pool.query(`INSERT INTO postry_templates(id,tenant_id,project_id,name,subject,text_body,html_body)
      VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,
      text_body=excluded.text_body,html_body=excluded.html_body,updated_at=clock_timestamp()
      RETURNING id,name,subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"`,
    [randomUUID(), owner.tenantId, owner.projectId, name.trim(), subject, text, html]);
    return result.rows[0];
  }

  async renderTemplate({ apiKey, name, variables = {} }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (!variables || typeof variables !== 'object' || Array.isArray(variables)) throw invalid('variables must be an object');
    const result = await this.pool.query('SELECT subject,text_body AS text,html_body AS html FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3',
      [owner.tenantId, owner.projectId, name]);
    if (!result.rowCount) throw invalid('template not found', 404);
    let renderedBytes = 0;
    const interpolate = (value, escape) => value.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_, path) => {
      const raw = path.split('.').reduce((object, part) => object != null && Object.hasOwn(Object(object), part) ? object[part] : undefined, variables);
      const text = raw == null ? '' : String(raw);
      const replacement = escape ? text.replace(/[&<>"']/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char])) : text;
      renderedBytes += Buffer.byteLength(replacement);
      if (renderedBytes > 1024 * 1024) throw invalid('rendered template exceeds 1 MiB', 413);
      return replacement;
    });
    const subject = interpolate(result.rows[0].subject, false);
    if (/[\r\n]/.test(subject) || subject.length > 998) throw invalid('rendered template subject is invalid');
    return { subject, text: interpolate(result.rows[0].text, false), html: interpolate(result.rows[0].html, true) };
  }

  async storeInbound({ tenantId, projectId, mailboxId, envelopeFrom = null, subject = '', text = '', html = '', rawMime, status = 'accepted', authResults = {}, messageId = null, inReplyTo = null, references = [], _client = null }) {
    if (typeof tenantId !== 'string' || !tenantId || typeof projectId !== 'string' || !projectId) throw invalid('tenantId and projectId are required');
    if (!Buffer.isBuffer(rawMime)) throw invalid('rawMime must be a Buffer');
    const id = randomUUID();
    const eventId = randomUUID();
    const ownsClient = !_client;
    const client = _client ?? await this.pool.connect();
    try {
      if (ownsClient) await client.query('BEGIN');
      const inserted = await client.query(`INSERT INTO postry_inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,
        raw_mime,status,auth_results,message_id_header,in_reply_to,references_json)
        SELECT $1,$2,$3,id,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13::jsonb FROM postry_mailboxes
        WHERE id=$14 AND tenant_id=$2 AND project_id=$3 RETURNING id`,
      [id, tenantId, projectId, envelopeFrom, subject, text, html, rawMime, status, JSON.stringify(authResults), messageId, inReplyTo,
        JSON.stringify(references), mailboxId]);
      if (!inserted.rowCount) throw invalid('mailbox not found', 404);
      const payload = { id: eventId, type: 'inbound.received', createdAt: timestamp(), data: { mailboxId, status } };
      await client.query('INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload) VALUES($1,$2,$3,$4,$5::jsonb)',
        [eventId, tenantId, projectId, 'inbound.received', JSON.stringify(payload)]);
      if (ownsClient) await client.query('COMMIT');
      return { id, mailboxId, status };
    } catch (error) {
      if (ownsClient) await client.query('ROLLBACK');
      throw error;
    } finally { if (ownsClient) client.release(); }
  }

  async listenSmtp({ host = '127.0.0.1', port = 0, key, cert, requireTls = false, maxMessageBytes = 1024 * 1024 } = {}) {
    if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('PostgresStore SMTP listener is restricted to loopback');
    if ((key && !cert) || (!key && cert)) throw invalid('SMTP TLS requires both key and cert');
    if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024 || maxMessageBytes > 10 * 1024 * 1024) throw invalid('maxMessageBytes is invalid');
    const smtp = new SMTPServer({
      name: 'localhost', ...(key && cert ? { key, cert } : {}), secure: false,
      authOptional: true, disabledCommands: ['AUTH'], hideSTARTTLS: !key || !cert,
      size: maxMessageBytes, maxClients: 20, maxRecipients: 100, disableReverseLookup: true, logger: false,
      onConnect: (session, callback) => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(session.remoteAddress)
        ? callback() : callback(Object.assign(new Error('local receiver only'), { responseCode: 554 })),
      onMailFrom: (_address, session, callback) => requireTls && !session.secure
        ? callback(Object.assign(new Error('TLS is required'), { responseCode: 530 })) : callback(),
      onRcptTo: (recipient, _session, callback) => {
        void this.pool.query(`SELECT id FROM postry_mailboxes WHERE lower(address)=lower($1)
          UNION ALL SELECT mailbox_id AS id FROM postry_mailbox_aliases WHERE lower(address)=lower($1) LIMIT 2`, [recipient.address])
          .then((result) => callback(result.rowCount === 1 ? undefined : Object.assign(new Error('recipient not accepted'), { responseCode: 550 })))
          .catch(() => callback(Object.assign(new Error('temporary storage error'), { responseCode: 451 })));
      },
      onData: (stream, session, callback) => {
        const chunks = [];
        let size = 0;
        let oversized = false;
        stream.on('data', (chunk) => {
          size += chunk.length;
          if (size > maxMessageBytes) { oversized = true; chunks.length = 0; }
          else if (!oversized) chunks.push(chunk);
        });
        stream.once('error', () => callback(Object.assign(new Error('message stream failed'), { responseCode: 451 })));
        stream.once('end', () => {
          if (oversized || stream.sizeExceeded) return callback(Object.assign(new Error('message too large'), { responseCode: 552 }));
          const rawMime = Buffer.concat(chunks);
          void simpleParser(rawMime).then(async (parsed) => {
            const recipients = [...new Set(session.envelope.rcptTo.map((item) => address(item.address, 'recipient')))];
            const client = await this.pool.connect();
            try {
              await client.query('BEGIN');
            for (const recipient of recipients) {
              const matches = await client.query(`SELECT id,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_mailboxes WHERE lower(address)=$1
                UNION ALL SELECT m.id,m.tenant_id AS "tenantId",m.project_id AS "projectId" FROM postry_mailbox_aliases a
                JOIN postry_mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=$1 LIMIT 2`, [recipient]);
              if (matches.rowCount !== 1) throw Object.assign(new Error('recipient no longer exists'), { responseCode: 451 });
              const mailbox = matches.rows[0];
              await this.storeInbound({ tenantId: mailbox.tenantId, projectId: mailbox.projectId, mailboxId: mailbox.id,
                envelopeFrom: session.envelope.mailFrom?.address ?? null, subject: parsed.subject ?? '', text: parsed.text ?? '',
                html: typeof parsed.html === 'string' ? parsed.html : '', rawMime, messageId: parsed.messageId ?? null,
                inReplyTo: parsed.inReplyTo ?? null,
                references: Array.isArray(parsed.references) ? parsed.references : (String(parsed.references ?? '').match(/<[^>]+>/g) ?? []), _client: client });
            }
              await client.query('COMMIT');
            } catch (error) {
              await client.query('ROLLBACK');
              throw error;
            } finally { client.release(); }
            callback(null, 'Message stored locally');
          }).catch((error) => callback(Object.assign(new Error(error.responseCode ? error.message : 'temporary storage error'), { responseCode: error.responseCode ?? 451 })));
        });
      },
    });
    return new Promise((resolveListen, reject) => {
      const onError = (error) => reject(error);
      smtp.once('error', onError);
      smtp.listen(port, host, () => {
        smtp.removeListener('error', onError);
        let closed = false;
        const close = () => new Promise((resolveClose, rejectClose) => {
          if (closed) return resolveClose();
          closed = true;
          smtp.close((error) => {
            this.listeners.delete(close);
            error ? rejectClose(error) : resolveClose();
          });
        });
        this.listeners.add(close);
        resolveListen({ host, port: smtp.server.address().port, close });
      });
    });
  }

  startWorker({ workerId = randomUUID(), pollIntervalMs = 250, leaseMs = 30_000, onError = () => {} } = {}) {
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10 || pollIntervalMs > 60_000) throw invalid('pollIntervalMs is invalid');
    let stopped = false;
    let timer;
    let inFlight = null;
    const worker = { close: async () => { stopped = true; clearTimeout(timer); this.workers.delete(worker); await inFlight; } };
    const tick = async () => {
      if (stopped) return;
      inFlight = (async () => {
        const job = await this.claimMessage({ workerId, leaseMs });
        if (!job) return null;
        if (this.smtpTransport) return this.deliverClaimed(job);
        await this.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
        return { id: job.payload.messageId, status: 'captured_local' };
      })().catch((error) => {
        try { onError({ code: /^[A-Z0-9_]{1,50}$/.test(error.code ?? '') ? error.code : 'worker_error' }); } catch {}
      });
      await inFlight;
      inFlight = null;
      if (!stopped) timer = setTimeout(tick, pollIntervalMs);
    };
    this.workers.add(worker);
    tick();
    return worker;
  }

  async listMailboxMessages({ apiKey, mailboxId, limit = 50 } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid('limit must be from 1 to 100');
    const mailbox = await this.pool.query('SELECT 1 FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3',
      [mailboxId, owner.tenantId, owner.projectId]);
    if (!mailbox.rowCount) throw invalid('mailbox not found', 404);
    const result = await this.pool.query(`SELECT id,envelope_from AS "from",subject,text_body AS text,html_body AS html,status,auth_results AS "authResults",
      message_id_header AS "messageId",in_reply_to AS "inReplyTo",references_json AS "references",created_at AS "createdAt"
      FROM postry_inbound_messages WHERE mailbox_id=$1 AND tenant_id=$2 AND project_id=$3 ORDER BY created_at DESC LIMIT $4`,
    [mailboxId, owner.tenantId, owner.projectId, limit]);
    return result.rows;
  }

  async listThreads({ apiKey, mailboxId, limit = 50 } = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid('limit must be from 1 to 100');
    const messages = await this.listMailboxMessages({ apiKey, mailboxId, limit: 100 });
    const threads = new Map();
    for (const message of messages) {
      const references = Array.isArray(message.references) ? message.references : [];
      const id = references[0] ?? message.inReplyTo ?? message.messageId ?? `${message.from ?? ''}:${message.subject.trim().toLowerCase()}`;
      const thread = threads.get(id) ?? { id, subject: message.subject, messages: [] };
      thread.messages.push(message);
      threads.set(id, thread);
    }
    return [...threads.values()].slice(0, limit);
  }

  async listEvents({ apiKey, limit = 50 } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid('limit must be from 1 to 100');
    const result = await this.pool.query(`SELECT id,event_type AS type,payload,created_at AS "createdAt" FROM postry_events
      WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit]);
    return result.rows;
  }

  async send(input) {
    const owner = await this.#authenticate(input?.apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const message = messagePayload(input);
    await this.#requireVerifiedDomain(owner, message.from, 'sender');
    const payloadHash = createHash('sha256').update(JSON.stringify({ from: message.from, to: message.to,
      subject: message.subject, text: message.text, html: message.html })).digest('hex');
    const client = await this.pool.connect();
    const id = randomUUID();
    const jobId = randomUUID();
    try {
      await client.query('BEGIN');
      if (message.idempotencyKey) {
        const existing = await client.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
          WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, message.idempotencyKey]);
        if (existing.rowCount) {
          if (existing.rows[0].payloadHash !== payloadHash) throw invalid('idempotency key was already used with a different payload', 409);
          await client.query('COMMIT');
          return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
        }
      }
      await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
      const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
        WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
      if (pending.rows[0].count >= this.maxPendingJobs) throw invalid('PostgreSQL queue is full', 503);
      await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash)
        VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued',$9,$10)`,
      [id, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject, message.text, message.html, message.idempotencyKey, payloadHash]);
      await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status)
        VALUES($1,$2,$3,$4::jsonb,'queued')`, [jobId, owner.tenantId, owner.projectId, JSON.stringify({ messageId: id })]);
      const eventId = randomUUID();
      const event = { id: eventId, type: 'message.queued', createdAt: timestamp(), data: { messageId: id } };
      await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
        [eventId, owner.tenantId, owner.projectId, id, event.type, JSON.stringify(event)]);
      await client.query('COMMIT');
      return { id, status: 'queued', duplicate: false };
    } catch (error) {
      await client.query('ROLLBACK');
      if (error.code === '23505' && message.idempotencyKey) {
        const existing = await this.pool.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
          WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, message.idempotencyKey]);
        if (existing.rowCount && existing.rows[0].payloadHash === payloadHash) return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
        if (existing.rowCount) throw invalid('idempotency key was already used with a different payload', 409);
      }
      throw error;
    } finally { client.release(); }
  }

  async listMessages({ apiKey, limit = 50 } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw invalid('limit must be from 1 to 100');
    const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,status,created_at AS "createdAt"
      FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit]);
    return result.rows;
  }

  async getMessage({ apiKey, id }) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,status,
      created_at AS "createdAt" FROM postry_messages WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [id, owner.tenantId, owner.projectId]);
    if (!result.rowCount) throw invalid('message not found', 404);
    return result.rows[0];
  }

  async claimMessage(options = {}) {
    await this.pool.query(`UPDATE postry_jobs SET status='failed',completed_at=clock_timestamp(),last_error_code='retry_window_expired'
      WHERE status='queued' AND created_at<=clock_timestamp()-($1 * interval '1 millisecond')`, [this.retryWindowMs]);
    await this.pool.query(`UPDATE postry_messages m SET status='bounced' FROM postry_jobs j
      WHERE j.payload->>'messageId'=m.id::text AND j.tenant_id=m.tenant_id AND j.project_id=m.project_id
        AND j.status='failed' AND j.last_error_code='retry_window_expired' AND m.status='queued'`);
    const job = await this.queue.claim(options);
    if (!job) return null;
    const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
      FROM postry_messages WHERE id=$1 AND tenant_id=$2 AND project_id=$3`,
    [job.payload.messageId, job.tenant_id, job.project_id]);
    if (!result.rowCount) {
      await this.queue.fail({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId,
        errorCode: 'message_missing', retryDelayMs: 0 });
      throw new Error('queued message payload could not be found in its tenant/project scope');
    }
    return { ...job, leaseMs: options.leaseMs ?? 30_000, message: result.rows[0] };
  }

  async deliverNext(options = {}) {
    if (!this.smtpTransport) throw new Error('smtpTransport must be configured to deliver PostgreSQL jobs');
    const job = await this.claimMessage(options);
    if (!job) return null;
    return this.deliverClaimed(job);
  }

  async deliverClaimed(job) {
    let heartbeatError = null;
    const leaseMs = job.leaseMs ?? 30_000;
    const heartbeat = setInterval(() => {
      this.pool.query(`UPDATE postry_jobs SET lease_expires_at=clock_timestamp()+($1 * interval '1 millisecond')
        WHERE id=$2 AND tenant_id=$3 AND project_id=$4 AND status='processing' AND lease_owner=$5`,
      [leaseMs, job.id, job.tenant_id, job.project_id, job.workerId]).catch((error) => { heartbeatError = error; });
    }, Math.max(50, Math.floor(leaseMs / 3)));
    heartbeat.unref?.();
    try {
      return await this.#deliverClaimedWithLease({ ...job, leaseHeartbeatError: () => heartbeatError });
    } finally { clearInterval(heartbeat); }
  }

  async #deliverClaimedWithLease(job) {
    const { tenant_id: tenantId, project_id: projectId, messageId } = { ...job, messageId: job.payload.messageId };
    for (const recipient of job.message.to) {
      await this.pool.query(`INSERT INTO postry_delivery_recipients(tenant_id,project_id,message_id,recipient,status)
        VALUES($1,$2,$3,$4,'queued') ON CONFLICT(tenant_id,project_id,message_id,recipient) DO NOTHING`,
      [tenantId, projectId, messageId, recipient]);
    }
    const pending = await this.pool.query(`SELECT recipient FROM postry_delivery_recipients
      WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='queued' ORDER BY recipient`, [tenantId, projectId, messageId]);
    let result;
    const acceptedPersisted = new Set();
    try {
      const message = createMimeMessage(job.message, { messageId, dkim: this.smtpTransport.dkim });
      if (this.smtpTransport.direct) {
        const accepted = [];
        const rejected = [];
        for (const item of pending.rows) {
          try {
            await sendDirectSmtp({ ...this.smtpTransport, sender: job.message.from, recipient: item.recipient, message, envelopeId: messageId });
            await this.pool.query(`UPDATE postry_delivery_recipients SET status='accepted',response_code=250,attempts=attempts+1,updated_at=clock_timestamp()
              WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND recipient=$4`, [tenantId, projectId, messageId, item.recipient]);
            await this.#recordEvent({ tenantId, projectId, messageId, type: 'delivery.accepted', data: { recipient: item.recipient, responseCode: 250 } });
            acceptedPersisted.add(item.recipient);
            accepted.push(item.recipient);
          } catch (error) { rejected.push({ recipient: item.recipient, code: error.responseCode ?? (error.retryable === false ? 550 : 451) }); }
        }
        if (!accepted.length && rejected.length && rejected.some((item) => item.code < 500)) {
          throw Object.assign(new Error('recipient delivery temporarily failed'), { retryable: true, rejected });
        }
        result = { accepted, rejected };
      } else {
        result = await sendSmtp({ ...this.smtpTransport, sender: job.message.from,
          recipients: pending.rows.map((row) => row.recipient), message, envelopeId: messageId });
      }
      if (job.leaseHeartbeatError?.()) throw Object.assign(new Error('SMTP delivery lease could not be renewed'), { deliveryUncertain: true, code: 'SMTP_DELIVERY_UNCERTAIN' });
    } catch (error) {
      if (error.deliveryUncertain) {
        const client = await this.pool.connect();
        try {
          await client.query('BEGIN');
          await client.query(`UPDATE postry_jobs SET status='delivery_uncertain',last_error_code='smtp_delivery_uncertain',
            lease_owner=NULL,lease_expires_at=NULL WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND lease_owner=$4`,
          [job.id, tenantId, projectId, job.workerId]);
          await client.query("UPDATE postry_messages SET status='delivery_uncertain' WHERE id=$1 AND tenant_id=$2 AND project_id=$3", [messageId, tenantId, projectId]);
          await client.query(`UPDATE postry_delivery_recipients SET status='delivery_uncertain',updated_at=clock_timestamp()
            WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='queued'`, [tenantId, projectId, messageId]);
          const eventId = randomUUID(); const event = { id: eventId, type: 'delivery.uncertain', createdAt: timestamp(), data: { messageId } };
          await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
            [eventId, tenantId, projectId, messageId, event.type, JSON.stringify(event)]);
          await client.query('COMMIT');
        } catch (failure) { await client.query('ROLLBACK'); throw failure; }
        finally { client.release(); }
        return { id: messageId, status: 'delivery_uncertain', errorCode: 'SMTP_DELIVERY_UNCERTAIN' };
      }
      for (const rejected of error.rejected ?? []) {
        const status = rejected.code >= 500 ? 'bounced' : 'queued';
        await this.pool.query(`UPDATE postry_delivery_recipients SET status=$1,response_code=$2,attempts=attempts+1,updated_at=clock_timestamp()
          WHERE tenant_id=$3 AND project_id=$4 AND message_id=$5 AND recipient=$6`, [status, rejected.code, tenantId, projectId, messageId, rejected.recipient]);
      }
      const retry = await this.failMessage({ tenantId, projectId, jobId: job.id, workerId: job.workerId,
        errorCode: 'smtp_delivery_failure',
        retryDelayMs: error.retryable === false ? 0 : deliveryRetryDelay(this.smtpTransport, job.attempts),
        maxAttempts: error.retryable === false ? 1 : this.maxAttempts,
        terminalStatus: error.retryable === false ? 'bounced' : 'failed' });
      return { id: messageId, status: retry?.status === 'failed' && error.retryable === false ? 'bounced' : retry?.status ?? 'lease_lost' };
    }

    for (const recipient of result.accepted) {
      if (acceptedPersisted.has(recipient)) continue;
      await this.pool.query(`UPDATE postry_delivery_recipients SET status='accepted',response_code=250,attempts=attempts+1,updated_at=clock_timestamp()
        WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND recipient=$4`, [tenantId, projectId, messageId, recipient]);
      await this.#recordEvent({ tenantId, projectId, messageId, type: 'delivery.accepted', data: { recipient, responseCode: 250 } });
    }
    for (const rejected of result.rejected) {
      const status = rejected.code >= 500 ? 'bounced' : 'queued';
      await this.pool.query(`UPDATE postry_delivery_recipients SET status=$1,response_code=$2,attempts=attempts+1,updated_at=clock_timestamp()
        WHERE tenant_id=$3 AND project_id=$4 AND message_id=$5 AND recipient=$6`, [status, rejected.code, tenantId, projectId, messageId, rejected.recipient]);
      await this.#recordEvent({ tenantId, projectId, messageId, type: status === 'bounced' ? 'delivery.bounced' : 'delivery.deferred',
        data: { recipient: rejected.recipient, responseCode: rejected.code } });
    }
    const waiting = result.rejected.some((item) => item.code < 500);
    if (waiting) {
      const retry = await this.failMessage({ tenantId, projectId, jobId: job.id, workerId: job.workerId,
        errorCode: 'smtp_recipient_deferred', retryDelayMs: deliveryRetryDelay(this.smtpTransport, job.attempts) });
      return { id: messageId, status: retry?.status ?? 'lease_lost' };
    }
    const accepted = result.accepted.length;
    const bounced = result.rejected.length;
    const status = accepted && bounced ? 'partial_bounce' : accepted ? 'accepted_by_smtp' : 'bounced';
    await this.completeMessage({ tenantId, projectId, jobId: job.id, workerId: job.workerId, status });
    return { id: messageId, status, accepted: result.accepted, rejected: result.rejected };
  }

  async completeMessage({ tenantId, projectId, jobId, workerId, status = 'captured_local' }) {
    if (!['captured_local', 'accepted_by_smtp', 'partial_bounce', 'bounced'].includes(status)) throw invalid('status is invalid');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query(`UPDATE postry_jobs SET status='completed',completed_at=clock_timestamp(),lease_owner=NULL,
        lease_expires_at=NULL,last_error_code=NULL WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND status='processing'
        AND lease_owner=$4 AND lease_expires_at>clock_timestamp() RETURNING payload`, [jobId, tenantId, projectId, workerId]);
      if (!result.rowCount) { await client.query('ROLLBACK'); return false; }
      const updated = await client.query('UPDATE postry_messages SET status=$1 WHERE id=$2 AND tenant_id=$3 AND project_id=$4',
        [status, result.rows[0].payload.messageId, tenantId, projectId]);
      if (!updated.rowCount) throw new Error('completed PostgreSQL job has no scoped message');
      const eventId = randomUUID();
      const type = status === 'captured_local' ? 'message.captured_local' : `message.${status}`;
      const event = { id: eventId, type, createdAt: timestamp(), data: { messageId: result.rows[0].payload.messageId, status } };
      await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
        [eventId, tenantId, projectId, result.rows[0].payload.messageId, type, JSON.stringify(event)]);
      await client.query('COMMIT');
      return true;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

  async failMessage({ tenantId, projectId, jobId, workerId, errorCode = 'processing_failed', retryDelayMs = 1000, maxAttempts = this.maxAttempts, terminalStatus = 'failed' }) {
    if (!/^[a-z0-9_]{1,50}$/.test(errorCode)) throw invalid('errorCode is invalid');
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000) throw invalid('retryDelayMs is invalid');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) throw invalid('maxAttempts is invalid');
    if (!['failed', 'bounced'].includes(terminalStatus)) throw invalid('terminalStatus is invalid');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query(`UPDATE postry_jobs SET
        status=CASE WHEN attempts>=$1 OR created_at<=clock_timestamp()-($8 * interval '1 millisecond') THEN 'failed' ELSE 'queued' END,
        available_at=clock_timestamp()+($2 * interval '1 millisecond'),last_error_code=$3,lease_owner=NULL,lease_expires_at=NULL,
        completed_at=CASE WHEN attempts>=$1 OR created_at<=clock_timestamp()-($8 * interval '1 millisecond') THEN clock_timestamp() ELSE NULL END
        WHERE id=$4 AND tenant_id=$5 AND project_id=$6 AND status='processing' AND lease_owner=$7
          AND lease_expires_at>clock_timestamp() RETURNING status,attempts,payload`,
      [maxAttempts, retryDelayMs, errorCode, jobId, tenantId, projectId, workerId, this.retryWindowMs]);
      if (!result.rowCount) { await client.query('ROLLBACK'); return null; }
      if (result.rows[0].status === 'failed') {
        const updated = await client.query(`UPDATE postry_messages SET status=$4
          WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [result.rows[0].payload.messageId, tenantId, projectId, terminalStatus]);
        if (!updated.rowCount) throw new Error('failed PostgreSQL job has no scoped message');
        const eventId = randomUUID();
        const eventType = terminalStatus === 'bounced' ? 'message.bounced' : 'message.failed';
        const event = { id: eventId, type: eventType, createdAt: timestamp(), data: { messageId: result.rows[0].payload.messageId, errorCode } };
        await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
          [eventId, tenantId, projectId, result.rows[0].payload.messageId, eventType, JSON.stringify(event)]);
      }
      await client.query('COMMIT');
      return { status: result.rows[0].status, attempts: result.rows[0].attempts };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

  async queueStats({ apiKey } = {}) {
    const owner = await this.#authenticate(apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    return this.queue.stats(owner);
  }

  listenApi({ host = '127.0.0.1', port = 0 } = {}) {
    if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('PostgreSQL API can only bind to loopback in this release');
    const server = createServer(async (request, response) => {
      const requestId = randomUUID();
      const sendJson = (status, body) => {
        response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-request-id': requestId });
        response.end(JSON.stringify(body));
      };
      const apiKey = (request.headers.authorization ?? '').startsWith('Bearer ')
        ? request.headers.authorization.slice(7) : undefined;
      const readJson = async () => {
        const chunks = [];
        let size = 0;
        for await (const chunk of request) {
          size += chunk.length;
          if (size > MAX_API_BODY_BYTES) throw invalid('request exceeds limit', 413);
          chunks.push(chunk);
        }
        return JSON.parse(Buffer.concat(chunks).toString('utf8'));
      };
      const run = async (operation, status = 200) => {
        try { sendJson(status, await operation()); }
        catch (error) {
          const code = error.statusCode ?? (error instanceof SyntaxError || error instanceof URIError ? 400 : 500);
          sendJson(code, { error: { code: code === 401 ? 'unauthorized' : 'request_failed', message: code === 500 ? 'internal error' : error.message }, requestId });
        }
      };
      let url;
      try { url = new URL(request.url ?? '/', 'http://127.0.0.1'); }
      catch { return sendJson(400, { error: { code: 'request_failed', message: 'invalid request target' }, requestId }); }
      const dashboardFile = DASHBOARD_FILES.get(url.pathname);
      if (request.method === 'GET' && dashboardFile) {
        response.writeHead(200, { 'content-type': dashboardFile[1], 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
          'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" });
        return response.end(readFileSync(new URL(dashboardFile[0], import.meta.url)));
      }
      if (request.method === 'GET' && url.pathname === '/api/v1/health') return sendJson(200, { status: 'ok', mode: 'postgres' });
      if (request.method === 'GET' && url.pathname === '/api/v1/domains') {
        return run(async () => ({ data: await this.listDomains({ apiKey }) }));
      }
      if (request.method === 'POST' && url.pathname === '/api/v1/domains') {
        return run(async () => this.createDomain({ apiKey, domain: (await readJson()).domain }), 201);
      }
      const verifyDomainRoute = url.pathname.match(/^\/api\/v1\/domains\/([^/]+)\/verify$/);
      if (request.method === 'POST' && verifyDomainRoute) {
        return run(() => this.verifyDomain({ apiKey, domain: decodeURIComponent(verifyDomainRoute[1]) }));
      }
      if (request.method === 'GET' && url.pathname === '/api/v1/mailboxes') {
        return run(async () => ({ data: await this.listMailboxes({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) }));
      }
      if (request.method === 'POST' && url.pathname === '/api/v1/messages') {
        return run(async () => {
          const input = await readJson();
          return this.send({ ...input, apiKey, idempotencyKey: request.headers['idempotency-key'] ?? input.idempotencyKey });
        }, 202);
      }
      if (request.method === 'GET' && url.pathname === '/api/v1/messages') {
        return run(async () => ({ data: await this.listMessages({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) }));
      }
      if (request.method === 'POST' && url.pathname === '/api/v1/mailboxes') {
        return run(async () => this.createMailbox({ apiKey, address: (await readJson()).address }), 201);
      }
      if (request.method === 'GET' && url.pathname === '/api/v1/drafts') {
        return run(async () => ({ data: await this.listDrafts({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) }));
      }
      if (request.method === 'POST' && url.pathname === '/api/v1/drafts') {
        return run(async () => this.saveDraft({ ...await readJson(), apiKey }), 201);
      }
      const draftSend = url.pathname.match(/^\/api\/v1\/drafts\/([^/]+)\/send$/);
      if (request.method === 'POST' && draftSend) {
        return run(() => this.sendDraft({ apiKey, id: decodeURIComponent(draftSend[1]), idempotencyKey: request.headers['idempotency-key'] }), 202);
      }
      if (request.method === 'POST' && url.pathname === '/api/v1/templates') {
        return run(async () => this.saveTemplate({ ...await readJson(), apiKey }), 201);
      }
      const renderTemplate = url.pathname.match(/^\/api\/v1\/templates\/([^/]+)\/render$/);
      if (request.method === 'POST' && renderTemplate) {
        return run(async () => this.renderTemplate({ apiKey, name: decodeURIComponent(renderTemplate[1]), variables: (await readJson()).variables ?? {} }));
      }
      const mailboxMessages = url.pathname.match(/^\/api\/v1\/mailboxes\/([^/]+)\/messages$/);
      if (request.method === 'GET' && mailboxMessages) {
        return run(async () => ({ data: await this.listMailboxMessages({ apiKey, mailboxId: decodeURIComponent(mailboxMessages[1]),
          limit: Number(url.searchParams.get('limit') ?? 50) }) }));
      }
      const mailboxThreads = url.pathname.match(/^\/api\/v1\/mailboxes\/([^/]+)\/threads$/);
      if (request.method === 'GET' && mailboxThreads) {
        return run(async () => ({ data: await this.listThreads({ apiKey, mailboxId: decodeURIComponent(mailboxThreads[1]),
          limit: Number(url.searchParams.get('limit') ?? 50) }) }));
      }
      const aliasRoute = url.pathname.match(/^\/api\/v1\/mailboxes\/([^/]+)\/aliases$/);
      if (request.method === 'POST' && aliasRoute) {
        return run(async () => this.createAlias({ apiKey, mailboxId: decodeURIComponent(aliasRoute[1]), address: (await readJson()).address }), 201);
      }
      if (request.method === 'GET' && url.pathname === '/api/v1/events') {
        return run(async () => ({ data: await this.listEvents({ apiKey, limit: Number(url.searchParams.get('limit') ?? 50) }) }));
      }
      if (request.method === 'GET' && url.pathname === '/api/v1/queue') {
        return run(async () => ({ data: await this.queueStats({ apiKey }) }));
      }
      sendJson(404, { error: { code: 'not_found', message: 'route not found' }, requestId });
    });
    return new Promise((resolveListen, reject) => {
      const fail = (error) => reject(error);
      server.once('error', fail);
      server.listen(port, host, () => {
        server.removeListener('error', fail);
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
        resolveListen({ host, port: server.address().port, close });
      });
    });
  }

  async close() {
    await Promise.all([...this.workers].map((worker) => worker.close()));
    await Promise.all([...this.listeners].map((close) => close()));
    this.pool.removeListener('error', this.onPoolError);
    if (this.ownsPool) await this.pool.end();
  }
}
