import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { PostgresQueue } from './postgres-queue.js';

const timestamp = () => new Date().toISOString();
const keyDigest = (secret) => createHash('sha256').update(secret).digest('hex');
const invalid = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode });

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
  constructor({ connectionString, pool, maxPendingJobs = 1000, maxAttempts = 5 } = {}) {
    if (!pool && (typeof connectionString !== 'string' || !connectionString)) throw new TypeError('connectionString or pool is required');
    if (!Number.isInteger(maxPendingJobs) || maxPendingJobs < 1 || maxPendingJobs > 100_000) throw new RangeError('maxPendingJobs must be from 1 to 100000');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) throw new RangeError('maxAttempts must be from 1 to 100');
    this.pool = pool ?? new Pool({ connectionString, max: 10, application_name: 'postry-store' });
    this.ownsPool = !pool;
    this.maxPendingJobs = maxPendingJobs;
    this.maxAttempts = maxAttempts;
    this.queue = new PostgresQueue({ pool: this.pool, maxAttempts });
  }

  async migrate() {
    await this.pool.query(`CREATE TABLE IF NOT EXISTS postry_tenants (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp());
      CREATE TABLE IF NOT EXISTS postry_projects (
        id TEXT NOT NULL, tenant_id TEXT NOT NULL, name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        PRIMARY KEY(tenant_id,id), FOREIGN KEY(tenant_id) REFERENCES postry_tenants(id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_api_keys (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, name TEXT NOT NULL, digest CHAR(64) NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), revoked_at TIMESTAMPTZ,
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE TABLE IF NOT EXISTS postry_mailboxes (
        id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, project_id TEXT NOT NULL, address TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
        FOREIGN KEY(tenant_id,project_id) REFERENCES postry_projects(tenant_id,id) ON DELETE CASCADE);
      CREATE UNIQUE INDEX IF NOT EXISTS postry_mailboxes_address_unique ON postry_mailboxes(lower(address));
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
      CREATE INDEX IF NOT EXISTS postry_jobs_claim_idx ON postry_jobs(status,available_at,created_at);
      CREATE INDEX IF NOT EXISTS postry_jobs_scope_idx ON postry_jobs(tenant_id,project_id,status);`);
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

  async createApiKey({ tenantId, projectId, name }) {
    if (typeof name !== 'string' || !name.trim() || name.length > 100) throw invalid('name is required and must be at most 100 characters');
    const secret = `ptry_${randomBytes(32).toString('base64url')}`;
    const result = await this.pool.query(`INSERT INTO postry_api_keys(id,tenant_id,project_id,name,digest)
      VALUES($1,$2,$3,$4,$5) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",name,created_at AS "createdAt"`,
    [randomUUID(), tenantId, projectId, name.trim(), keyDigest(secret)]);
    return { ...result.rows[0], secret };
  }

  async #authenticate(apiKey) {
    if (typeof apiKey !== 'string' || apiKey.length < 20 || apiKey.length > 256) return null;
    const result = await this.pool.query(`SELECT tenant_id AS "tenantId",project_id AS "projectId" FROM postry_api_keys
      WHERE digest=$1 AND revoked_at IS NULL`, [keyDigest(apiKey)]);
    return result.rows[0] ?? null;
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
    const result = await this.pool.query(`INSERT INTO postry_mailboxes(id,tenant_id,project_id,address)
      VALUES($1,$2,$3,$4) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",address`,
    [mailbox.id, mailbox.tenantId, mailbox.projectId, mailbox.address]);
    return result.rows[0];
  }

  async send(input) {
    const owner = await this.#authenticate(input?.apiKey);
    if (!owner) throw invalid('unauthorized', 401);
    const message = messagePayload(input);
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
    return { ...job, message: result.rows[0] };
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
      await client.query('UPDATE postry_messages SET status=$1 WHERE id=$2 AND tenant_id=$3 AND project_id=$4',
        [status, result.rows[0].payload.messageId, tenantId, projectId]);
      await client.query('COMMIT');
      return true;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

  async failMessage({ tenantId, projectId, jobId, workerId, errorCode = 'processing_failed', retryDelayMs = 1000 }) {
    if (!/^[a-z0-9_]{1,50}$/.test(errorCode)) throw invalid('errorCode is invalid');
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000) throw invalid('retryDelayMs is invalid');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const result = await client.query(`UPDATE postry_jobs SET
        status=CASE WHEN attempts>=$1 THEN 'failed' ELSE 'queued' END,
        available_at=clock_timestamp()+($2 * interval '1 millisecond'),last_error_code=$3,lease_owner=NULL,lease_expires_at=NULL,
        completed_at=CASE WHEN attempts>=$1 THEN clock_timestamp() ELSE NULL END
        WHERE id=$4 AND tenant_id=$5 AND project_id=$6 AND status='processing' AND lease_owner=$7
          AND lease_expires_at>clock_timestamp() RETURNING status,attempts,payload`,
      [this.maxAttempts, retryDelayMs, errorCode, jobId, tenantId, projectId, workerId]);
      if (!result.rowCount) { await client.query('ROLLBACK'); return null; }
      if (result.rows[0].status === 'failed') {
        await client.query(`UPDATE postry_messages SET status='failed'
          WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [result.rows[0].payload.messageId, tenantId, projectId]);
      }
      await client.query('COMMIT');
      return { status: result.rows[0].status, attempts: result.rows[0].attempts };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

  async close() {
    if (this.ownsPool) await this.pool.end();
  }
}
