import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { resolveTxt } from 'node:dns/promises';
import { Pool } from 'pg';
import { normalizeScopes, normalizeInstant, normalizeLimits, forbidden, limitReached, REVALIDATE_AFTER_MS, REVALIDATE_MISSES } from './access.js';
import { attemptDelivery, deliveryRetryDelay, retriesExhausted, finalStatus, validateResolution, recipientCounts, statusAfterReport, messageReference, matchesReference, DSN_OUTCOMES, DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_WINDOW_MS } from './delivery.js';
import { normalizeMailDomain, domainOfAddress, domainVerificationRecord } from './domain-verification.js';
import { createApiServer, listenServer } from './http-api.js';
import { assertSmtpOptions, safeCode, startInboundSmtp } from './inbound-smtp.js';
import { createMimeMessage } from './mime.js';
import { PostgresQueue } from './postgres-queue.js';
import { applyPostgresSchema, markPostgresLookalikes } from './postgres-schema.js';
import { assertVariables, groupThreads, httpError, pageCursor, payloadHash, renderTemplate, validateAddress, validateDraft, validateIdempotencyKey, validateLimit, validateMessage, validateTemplate, MAX_MESSAGE_BYTES } from './rules.js';
import { createVault, SEALED_COLUMNS, encryptionContext } from './vault.js';
import { validateWebhook, postWebhook, webhookRetryDelay } from './webhook.js';
const timestamp = () => new Date().toISOString();
const keyDigest = (secret) => createHash('sha256').update(secret).digest('hex');
// Raised whenever migrate() changes the schema.
const SCHEMA_VERSION = 8;
function assertInteger(name, value, min, max) {
    if (!Number.isInteger(value) || value < min || value > max)
        throw new RangeError(`${name} must be from ${min} to ${max}`);
}
export class PostgresStore {
    dsnSecret;
    pool;
    ownsPool;
    onPoolError;
    maxPendingJobs;
    maxAttempts;
    retryWindowMs;
    queue;
    listeners;
    workers;
    smtpTransport;
    domainResolver;
    limits;
    vault;
    revalidatedAt;
    webhook;
    constructor({ connectionString, pool, maxPendingJobs = 1000, maxAttempts = DEFAULT_MAX_ATTEMPTS, smtpTransport = null, domainResolver = { resolveTxt }, retryWindowMs = DEFAULT_RETRY_WINDOW_MS, limits, encryption, webhook = null } = {}) {
        if (!pool && (typeof connectionString !== 'string' || !connectionString))
            throw new TypeError('connectionString or pool is required');
        assertInteger('maxPendingJobs', maxPendingJobs, 1, 100_000);
        assertInteger('maxAttempts', maxAttempts, 1, 100);
        assertInteger('retryWindowMs', retryWindowMs, 60_000, 30 * 24 * 60 * 60 * 1000);
        this.pool = pool ?? new Pool({ connectionString, max: 10, application_name: 'postry-store' });
        this.ownsPool = !pool;
        this.onPoolError = () => { };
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
        this.limits = normalizeLimits(limits);
        this.vault = createVault(encryption);
        this.revalidatedAt = 0;
        this.webhook = validateWebhook(webhook);
    }
    async migrate() {
        const lock = await this.pool.connect();
        try {
            await lock.query("SELECT pg_advisory_lock(hashtext('postry_migrate'))");
            await lock.query('CREATE TABLE IF NOT EXISTS postry_schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())');
            const { rows: [current] } = await lock.query('SELECT coalesce(max(version),0) AS version FROM postry_schema_migrations');
            if (current.version > SCHEMA_VERSION)
                throw new Error('database schema is newer than this version of Postry');
            await applyPostgresSchema(this.pool);
            if (current.version < 8)
                await markPostgresLookalikes(this.pool);
            await lock.query('INSERT INTO postry_schema_migrations(version) VALUES($1) ON CONFLICT DO NOTHING', [SCHEMA_VERSION]);
            return true;
        }
        finally {
            await lock.query("SELECT pg_advisory_unlock(hashtext('postry_migrate'))").catch(() => { });
            lock.release();
        }
    }
    async createTenant({ id = randomUUID(), name }) {
        if (typeof name !== 'string' || !name.trim() || name.length > 200)
            throw httpError('name is required and must be at most 200 characters');
        const result = await this.pool.query('INSERT INTO postry_tenants(id,name) VALUES($1,$2) RETURNING id,name,created_at AS "createdAt"', [id, name.trim()]);
        return result.rows[0];
    }
    async createProject({ tenantId, id = randomUUID(), name }) {
        if (typeof tenantId !== 'string' || !tenantId)
            throw httpError('tenantId is required');
        if (typeof name !== 'string' || !name.trim() || name.length > 200)
            throw httpError('name is required and must be at most 200 characters');
        const result = await this.pool.query('INSERT INTO postry_projects(id,tenant_id,name) VALUES($1,$2,$3) RETURNING id,tenant_id AS "tenantId",name', [id, tenantId, name.trim()]);
        return result.rows[0];
    }
    async createApiKey({ tenantId, projectId, name, expiresAt = null, scopes }) {
        if (typeof name !== 'string' || !name.trim() || name.length > 100)
            throw httpError('name is required and must be at most 100 characters');
        const expiry = normalizeInstant(expiresAt, 'expiresAt');
        const granted = normalizeScopes(scopes);
        const secret = `ptry_${randomBytes(32).toString('base64url')}`;
        const result = await this.pool.query(`INSERT INTO postry_api_keys(id,tenant_id,project_id,name,digest,expires_at,scopes)
      VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",name,created_at AS "createdAt",expires_at AS "expiresAt"`, [randomUUID(), tenantId, projectId, name.trim(), keyDigest(secret), expiry, granted]);
        return { ...result.rows[0], scopes: granted.split(','), secret };
    }
    // Issues a replacement with the same name, scopes and expiry, then revokes the old key.
    async rotateApiKey({ tenantId, projectId, keyId }) {
        const old = await this.pool.query(`SELECT name,scopes,expires_at AS "expiresAt" FROM postry_api_keys
      WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND revoked_at IS NULL`, [keyId, tenantId, projectId]);
        if (!old.rowCount)
            throw httpError('API key not found', 404);
        const { name, scopes, expiresAt } = old.rows[0];
        const next = await this.createApiKey({ tenantId, projectId, name, expiresAt: expiresAt?.toISOString() ?? null, scopes: scopes.split(',') });
        await this.revokeApiKey({ tenantId, projectId, keyId });
        return next;
    }
    async #authenticate(apiKey, scope) {
        if (typeof apiKey !== 'string' || apiKey.length < 20 || apiKey.length > 256)
            return null;
        const result = await this.pool.query(`SELECT tenant_id AS "tenantId",project_id AS "projectId",scopes FROM postry_api_keys
      WHERE digest=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())`, [keyDigest(apiKey)]);
        const key = result.rows[0];
        if (!key)
            return null;
        if (scope && !key.scopes.split(',').includes(scope))
            throw forbidden(scope);
        return { tenantId: key.tenantId, projectId: key.projectId };
    }
    #openBodies(row, table, id = row.id, tenantId = row.tenant_id ?? row.tenantId, projectId = row.project_id ?? row.projectId) {
        return { ...row,
            text: this.vault.open(row.text, encryptionContext(table, id, 'text_body', tenantId, projectId)),
            html: this.vault.open(row.html, encryptionContext(table, id, 'html_body', tenantId, projectId)) };
    }
    async #require(apiKey, scope) {
        const owner = await this.#authenticate(apiKey, scope);
        if (!owner)
            throw httpError('unauthorized', 401);
        return owner;
    }
    async #transaction(work) {
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            const result = await work(client);
            await client.query('COMMIT');
            return result;
        }
        catch (error) {
            await client.query('ROLLBACK');
            throw error;
        }
        finally {
            client.release();
        }
    }
    // Locking the project row serializes the count with the insert that follows it.
    async #assertRoom(client, table, resource, owner) {
        await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
        const { rows: [{ count }] } = await client.query(`SELECT count(*)::integer AS count FROM ${table} WHERE tenant_id=$1 AND project_id=$2`, [owner.tenantId, owner.projectId]);
        if (count >= this.limits[resource])
            throw limitReached(resource);
    }
    async deleteMailbox({ apiKey, id } = {}) {
        const owner = await this.#require(apiKey, 'manage');
        const scope = [owner.tenantId, owner.projectId, String(id)];
        return this.#transaction(async (client) => {
            const found = await client.query('SELECT address FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE', scope);
            if (!found.rowCount)
                throw httpError('mailbox not found', 404);
            await client.query(`DELETE FROM postry_mailbox_addresses WHERE address IN (
        SELECT lower(address) FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3
        UNION SELECT lower(address) FROM postry_mailbox_aliases WHERE tenant_id=$1 AND project_id=$2 AND mailbox_id=$3)`, scope);
            await client.query('DELETE FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3', scope);
            return { id: String(id), deleted: true };
        });
    }
    async deleteAlias({ apiKey, id } = {}) {
        const owner = await this.#require(apiKey, 'manage');
        return this.#transaction(async (client) => {
            const removed = await client.query('DELETE FROM postry_mailbox_aliases WHERE tenant_id=$1 AND project_id=$2 AND id=$3 RETURNING address', [owner.tenantId, owner.projectId, String(id)]);
            if (!removed.rowCount)
                throw httpError('alias not found', 404);
            await client.query('DELETE FROM postry_mailbox_addresses WHERE address=$1', [removed.rows[0].address.toLowerCase()]);
            return { id: String(id), deleted: true };
        });
    }
    async #deleteOne(apiKey, scope, sql, value, resource) {
        const owner = await this.#require(apiKey, scope);
        const result = await this.pool.query(sql, [owner.tenantId, owner.projectId, String(value)]);
        if (!result.rowCount)
            throw httpError(`${resource} not found`, 404);
        return { deleted: true };
    }
    async deleteDomain({ apiKey, domain } = {}) {
        return this.#deleteOne(apiKey, 'manage', 'DELETE FROM postry_verified_domains WHERE tenant_id=$1 AND project_id=$2 AND domain=$3', normalizeMailDomain(domain), 'domain');
    }
    async deleteDraft({ apiKey, id } = {}) {
        return this.#deleteOne(apiKey, 'send', 'DELETE FROM postry_drafts WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', id, 'draft');
    }
    async deleteTemplate({ apiKey, name } = {}) {
        return this.#deleteOne(apiKey, 'manage', 'DELETE FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', name, 'template');
    }
    // Retention: removes finished outbound mail, inbound mail and events older than the cutoff.
    async purge({ apiKey, before } = {}) {
        const owner = await this.#require(apiKey, 'manage');
        const cutoff = normalizeInstant(before, 'before');
        if (!cutoff)
            throw httpError('before is required');
        const scope = [owner.tenantId, owner.projectId, cutoff];
        const finished = `SELECT id FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3
      AND status IN ('captured_local','accepted_by_smtp','partial_bounce','bounced','delivered_to_remote','failed')`;
        return this.#transaction(async (client) => {
            await client.query(`DELETE FROM postry_jobs WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId' IN (SELECT id::text FROM (${finished}) done)`, scope);
            const events = await client.query('DELETE FROM postry_events WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3', scope);
            const messages = await client.query(`DELETE FROM postry_messages WHERE id IN (${finished})`, scope);
            const inbound = await client.query('DELETE FROM postry_inbound_messages WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3', scope);
            return { messages: messages.rowCount, inbound: inbound.rowCount, events: events.rowCount };
        });
    }
    // Rewrites stored bodies under the active key; run after rotating it and before dropping the old one.
    async reencrypt() {
        let rows = 0;
        for (const [name, columns] of SEALED_COLUMNS) {
            const table = `postry_${name}`;
            for (const { id } of (await this.pool.query(`SELECT id FROM ${table}`)).rows) {
                await this.#transaction(async (client) => {
                    const { rows: [row] } = await client.query(`SELECT tenant_id,project_id,${columns.join(',')} FROM ${table} WHERE id=$1 FOR UPDATE`, [id]);
                    const stale = row ? columns.filter((column) => this.vault.stale(row[column])) : [];
                    if (!stale.length)
                        return;
                    const context = (column) => encryptionContext(name, id, column, row.tenant_id, row.project_id);
                    const values = stale.map((column) => (column === 'raw_mime'
                        ? this.vault.sealBytes(this.vault.openBytes(row[column], context(column)), context(column))
                        : this.vault.seal(this.vault.open(row[column], context(column)), context(column))));
                    await client.query(`UPDATE ${table} SET ${stale.map((column, index) => `${column}=$${index + 2}`).join(',')} WHERE id=$1`, [id, ...values]);
                    rows += 1;
                });
            }
        }
        return { rows };
    }
    // Ownership is not permanent: a domain whose proof stays absent is unverified.
    async revalidateDomains({ resolver = this.domainResolver, now: at = new Date(), limit = 20 } = {}) {
        const due = new Date(at.getTime() - REVALIDATE_AFTER_MS).toISOString();
        const { rows: domains } = await this.pool.query(`SELECT domain,tenant_id AS "tenantId",project_id AS "projectId",verification_digest AS digest,misses
      FROM postry_verified_domains WHERE verified_at IS NOT NULL AND coalesce(checked_at,verified_at)<=$1
      ORDER BY coalesce(checked_at,verified_at) LIMIT $2`, [due, limit]);
        let revoked = 0;
        for (const row of domains) {
            let proven = false;
            try {
                const txt = await resolver.resolveTxt(`_postry-verification.${row.domain}`);
                proven = txt.map((parts) => (Array.isArray(parts) ? parts.join('') : String(parts)))
                    .some((value) => value.startsWith('postry-verification=') && keyDigest(value.slice('postry-verification='.length)) === row.digest);
            }
            catch (error) {
                if (!['ENODATA', 'ENOTFOUND'].includes(error.code))
                    continue; // a DNS outage is not evidence
            }
            const misses = proven ? 0 : row.misses + 1;
            const revoke = misses >= REVALIDATE_MISSES;
            if (revoke)
                revoked += 1;
            await this.pool.query(`UPDATE postry_verified_domains SET checked_at=$1,misses=$2,verified_at=CASE WHEN $3 THEN NULL ELSE verified_at END
        WHERE domain=$4 AND tenant_id=$5 AND project_id=$6`, [at.toISOString(), revoke ? 0 : misses, revoke, row.domain, row.tenantId, row.projectId]);
        }
        return { checked: domains.length, revoked };
    }
    async createDomain({ apiKey, domain }) {
        const owner = await this.#require(apiKey, 'manage');
        const normalized = normalizeMailDomain(domain);
        const token = randomBytes(32).toString('base64url');
        try {
            await this.#transaction(async (client) => {
                await this.#assertRoom(client, 'postry_verified_domains', 'domains', owner);
                await client.query(`INSERT INTO postry_verified_domains(domain,tenant_id,project_id,verification_digest)
          VALUES($1,$2,$3,$4)`, [normalized, owner.tenantId, owner.projectId, keyDigest(token)]);
            });
        }
        catch (error) {
            if (error.code === '23505')
                throw httpError('domain verification is already pending for this project', 409);
            throw error;
        }
        return { domain: normalized, verified: false, verificationRecord: domainVerificationRecord(normalized, token) };
    }
    async verifyDomain({ apiKey, domain, resolver = this.domainResolver }) {
        const owner = await this.#require(apiKey, 'manage');
        const normalized = normalizeMailDomain(domain);
        const result = await this.pool.query(`SELECT verification_digest,verified_at AS "verifiedAt" FROM postry_verified_domains
      WHERE domain=$1 AND tenant_id=$2 AND project_id=$3`, [normalized, owner.tenantId, owner.projectId]);
        if (!result.rowCount)
            throw httpError('domain not found', 404);
        if (result.rows[0].verifiedAt)
            return { domain: normalized, verified: true, verifiedAt: result.rows[0].verifiedAt };
        let txt;
        try {
            txt = await resolver.resolveTxt(`_postry-verification.${normalized}`);
        }
        catch (error) {
            if (['ENODATA', 'ENOTFOUND'].includes(error.code))
                throw httpError('domain verification TXT record not found', 403);
            throw httpError('domain verification DNS lookup failed', 503);
        }
        const values = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));
        const match = values.find((value) => value.startsWith('postry-verification='));
        const supplied = match ? keyDigest(match.slice('postry-verification='.length)) : null;
        const expected = result.rows[0].verification_digest;
        if (!supplied || supplied.length !== expected.length || !timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
            throw httpError('domain verification TXT value does not match', 403);
        }
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            const locked = await client.query(`SELECT verified_at AS "verifiedAt" FROM postry_verified_domains
        WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE`, [normalized, owner.tenantId, owner.projectId]);
            if (!locked.rowCount)
                throw httpError('domain not found', 404);
            if (locked.rows[0].verifiedAt) {
                await client.query('COMMIT');
                return { domain: normalized, verified: true, verifiedAt: locked.rows[0].verifiedAt };
            }
            const competitor = await client.query(`SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND verified_at IS NOT NULL
        AND (tenant_id<>$2 OR project_id<>$3)`, [normalized, owner.tenantId, owner.projectId]);
            if (competitor.rowCount)
                throw httpError('domain is already verified by another project', 409);
            const verified = await client.query(`UPDATE postry_verified_domains SET verified_at=clock_timestamp()
        WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 AND verified_at IS NULL RETURNING verified_at AS "verifiedAt"`, [normalized, owner.tenantId, owner.projectId]);
            await client.query('COMMIT');
            return { domain: normalized, verified: true, verifiedAt: verified.rows[0].verifiedAt };
        }
        catch (error) {
            await client.query('ROLLBACK');
            if (error.code === '23505')
                throw httpError('domain is already verified by another project', 409);
            throw error;
        }
        finally {
            client.release();
        }
    }
    async listDomains({ apiKey } = {}) {
        const owner = await this.#require(apiKey, 'read');
        const result = await this.pool.query(`SELECT domain,verified_at AS "verifiedAt" FROM postry_verified_domains
      WHERE tenant_id=$1 AND project_id=$2 ORDER BY domain`, [owner.tenantId, owner.projectId]);
        return result.rows.map((row) => ({ ...row, verified: Boolean(row.verifiedAt) }));
    }
    async #requireVerifiedDomain(owner, value, resource, client = this.pool) {
        const domain = domainOfAddress(value);
        const result = await client.query(`SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND tenant_id=$2
      AND project_id=$3 AND verified_at IS NOT NULL`, [domain, owner.tenantId, owner.projectId]);
        if (!result.rowCount)
            throw httpError(`${resource} domain has not been verified for this project`, 403);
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
        const owner = await this.#require(apiKey, 'manage');
        const mailbox = { id: randomUUID(), tenantId: owner.tenantId, projectId: owner.projectId, address: validateAddress(mailboxAddress, 'address').toLowerCase() };
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            await this.#requireVerifiedDomain(owner, mailbox.address, 'mailbox', client);
            await this.#assertRoom(client, 'postry_mailboxes', 'mailboxes', owner);
            await client.query('INSERT INTO postry_mailbox_addresses(address) VALUES($1)', [mailbox.address]);
            const result = await client.query(`INSERT INTO postry_mailboxes(id,tenant_id,project_id,address)
        VALUES($1,$2,$3,$4) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",address`, [mailbox.id, mailbox.tenantId, mailbox.projectId, mailbox.address]);
            await client.query('COMMIT');
            return result.rows[0];
        }
        catch (error) {
            await client.query('ROLLBACK');
            if (error.code === '23505')
                throw httpError('mailbox address is already registered', 409);
            throw error;
        }
        finally {
            client.release();
        }
    }
    async listMailboxes({ apiKey, limit = 50, before, beforeId } = {}) {
        const owner = await this.#require(apiKey, 'read');
        validateLimit(limit);
        const { time, id } = pageCursor(before, beforeId);
        const result = await this.pool.query(`SELECT id,tenant_id AS "tenantId",project_id AS "projectId",address,created_at AS "createdAt"
      FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
        return result.rows;
    }
    async createAlias({ apiKey, mailboxId, address: aliasAddress }) {
        const owner = await this.#require(apiKey, 'manage');
        const normalizedAddress = validateAddress(aliasAddress, 'address').toLowerCase();
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            await this.#requireVerifiedDomain(owner, normalizedAddress, 'alias', client);
            await this.#assertRoom(client, 'postry_mailbox_aliases', 'aliases', owner);
            await client.query('INSERT INTO postry_mailbox_addresses(address) VALUES($1)', [normalizedAddress]);
            const result = await client.query(`INSERT INTO postry_mailbox_aliases(id,tenant_id,project_id,mailbox_id,address)
        SELECT $1,$2,$3,id,$4 FROM postry_mailboxes WHERE id=$5 AND tenant_id=$2 AND project_id=$3
        RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",mailbox_id AS "mailboxId",address`, [randomUUID(), owner.tenantId, owner.projectId, normalizedAddress, mailboxId]);
            if (!result.rowCount)
                throw httpError('mailbox not found', 404);
            await client.query('COMMIT');
            return result.rows[0];
        }
        catch (error) {
            await client.query('ROLLBACK');
            if (error.code === '23505')
                throw httpError('address is already registered', 409);
            throw error;
        }
        finally {
            client.release();
        }
    }
    async saveDraft(input) {
        const owner = await this.#require(input?.apiKey, 'send');
        const { from, to, subject, text, html } = validateDraft(input ?? {});
        const id = String(input.id ?? randomUUID());
        const seal = (value, column) => this.vault.seal(value, encryptionContext('drafts', id, column, owner.tenantId, owner.projectId));
        const values = [id, owner.tenantId, owner.projectId, from, JSON.stringify(to), subject, seal(text, 'text_body'), seal(html, 'html_body')];
        const returning = 'RETURNING id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"';
        const result = await this.#transaction(async (client) => {
            if (input.id) {
                return client.query(`UPDATE postry_drafts SET from_address=$4,to_json=$5::jsonb,subject=$6,text_body=$7,html_body=$8,updated_at=clock_timestamp()
          WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3 ${returning}`, values);
            }
            await this.#assertRoom(client, 'postry_drafts', 'drafts', owner);
            return client.query(`INSERT INTO postry_drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8) ${returning}`, values);
        });
        if (!result.rowCount)
            throw httpError('draft not found', 404);
        return this.#openBodies(result.rows[0], 'drafts', id, owner.tenantId, owner.projectId);
    }
    async getDraft({ apiKey, id }) {
        const owner = await this.#require(apiKey, 'read');
        const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,
      created_at AS "createdAt",updated_at AS "updatedAt" FROM postry_drafts WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`, [String(id), owner.tenantId, owner.projectId]);
        if (!result.rowCount)
            throw httpError('draft not found', 404);
        return this.#openBodies(result.rows[0], 'drafts', result.rows[0].id, owner.tenantId, owner.projectId);
    }
    async listDrafts({ apiKey, limit = 50, before, beforeId } = {}) {
        const owner = await this.#require(apiKey, 'read');
        validateLimit(limit);
        const { time, id } = pageCursor(before, beforeId);
        const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,
      created_at AS "createdAt",updated_at AS "updatedAt" FROM postry_drafts
      WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR updated_at<$4 OR (updated_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY updated_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
        return result.rows.map((row) => this.#openBodies(row, 'drafts', row.id, owner.tenantId, owner.projectId));
    }
    async sendDraft({ apiKey, id, idempotencyKey }) {
        const owner = await this.#require(apiKey, 'send');
        validateIdempotencyKey(idempotencyKey);
        const client = await this.pool.connect();
        let hash;
        try {
            await client.query('BEGIN');
            const draft = await client.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
        FROM postry_drafts WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE`, [id, owner.tenantId, owner.projectId]);
            if (!draft.rowCount) {
                const previous = await client.query(`SELECT s.message_id AS id,m.status FROM postry_draft_sends s
          JOIN postry_messages m ON m.id=s.message_id AND m.tenant_id=s.tenant_id AND m.project_id=s.project_id
          WHERE s.draft_id::text=$1 AND s.tenant_id=$2 AND s.project_id=$3`, [id, owner.tenantId, owner.projectId]);
                if (!previous.rowCount)
                    throw httpError('draft not found', 404);
                await client.query('COMMIT');
                return { id: previous.rows[0].id, status: previous.rows[0].status, duplicate: true };
            }
            const stored = this.#openBodies(draft.rows[0], 'drafts', id, owner.tenantId, owner.projectId);
            if (!stored.to.length || (!stored.text && !stored.html))
                throw httpError('draft requires recipients and a message body before sending');
            const message = { ...validateMessage(stored), idempotencyKey: idempotencyKey ?? null };
            hash = payloadHash(message);
            await this.#requireVerifiedDomain(owner, message.from, 'sender', client);
            await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
            const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
        WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
            if (pending.rows[0].count >= this.maxPendingJobs)
                throw httpError('PostgreSQL queue is full', 503);
            const messageId = randomUUID();
            const jobId = randomUUID();
            const eventId = randomUUID();
            await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash)
        VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued',$9,$10)`, [messageId, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject,
                this.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenantId, owner.projectId)),
                this.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenantId, owner.projectId)), message.idempotencyKey, hash]);
            await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status)
        VALUES($1,$2,$3,$4::jsonb,'queued')`, [jobId, owner.tenantId, owner.projectId, JSON.stringify({ messageId })]);
            const event = { id: eventId, type: 'message.queued', createdAt: timestamp(), data: { messageId } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [eventId, owner.tenantId, owner.projectId, messageId, event.type, JSON.stringify(event)]);
            await client.query(`INSERT INTO postry_draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key)
        VALUES($1,$2,$3,$4,$5)`, [owner.tenantId, owner.projectId, id, messageId, message.idempotencyKey]);
            const removed = await client.query('DELETE FROM postry_drafts WHERE id=$1 AND tenant_id=$2 AND project_id=$3', [id, owner.tenantId, owner.projectId]);
            if (!removed.rowCount)
                throw new Error('draft changed while it was being sent');
            await client.query('COMMIT');
            return { id: messageId, status: 'queued', duplicate: false };
        }
        catch (error) {
            await client.query('ROLLBACK');
            if (error.code === '23505' && idempotencyKey) {
                const existing = await this.pool.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
          WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, idempotencyKey]);
                if (existing.rowCount && existing.rows[0].payloadHash === hash) {
                    return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
                }
                throw httpError('idempotency key was already used', 409);
            }
            throw error;
        }
        finally {
            client.release();
        }
    }
    async saveTemplate(input) {
        const owner = await this.#require(input?.apiKey, 'manage');
        const { name, subject, text, html } = validateTemplate(input);
        const result = await this.#transaction(async (client) => {
            await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
            const existing = await client.query('SELECT id FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', [owner.tenantId, owner.projectId, name]);
            if (!existing.rowCount)
                await this.#assertRoom(client, 'postry_templates', 'templates', owner);
            const templateId = existing.rows[0]?.id ?? randomUUID();
            return client.query(`INSERT INTO postry_templates(id,tenant_id,project_id,name,subject,text_body,html_body)
      VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,
      text_body=excluded.text_body,html_body=excluded.html_body,updated_at=clock_timestamp()
      RETURNING id,name,subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"`, [templateId, owner.tenantId, owner.projectId, name, subject,
                this.vault.seal(text, encryptionContext('templates', templateId, 'text_body', owner.tenantId, owner.projectId)),
                this.vault.seal(html, encryptionContext('templates', templateId, 'html_body', owner.tenantId, owner.projectId))]);
        });
        return this.#openBodies(result.rows[0], 'templates', result.rows[0].id, owner.tenantId, owner.projectId);
    }
    async renderTemplate({ apiKey, name, variables = {} }) {
        const owner = await this.#require(apiKey, 'send');
        assertVariables(variables);
        const result = await this.pool.query('SELECT id,subject,text_body AS text,html_body AS html FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', [owner.tenantId, owner.projectId, name]);
        if (!result.rowCount)
            throw httpError('template not found', 404);
        return renderTemplate(this.#openBodies(result.rows[0], 'templates', result.rows[0].id, owner.tenantId, owner.projectId), variables);
    }
    async storeInbound({ _client = null, ...input }) {
        if (typeof input.tenantId !== 'string' || !input.tenantId || typeof input.projectId !== 'string' || !input.projectId)
            throw httpError('tenantId and projectId are required');
        if (!Buffer.isBuffer(input.rawMime))
            throw httpError('rawMime must be a Buffer');
        return _client ? this.#insertInbound(_client, input) : this.#transaction((client) => this.#insertInbound(client, input));
    }
    async #insertInbound(client, { tenantId, projectId, mailboxId, envelopeFrom = null, subject = '', text = '', html = '', rawMime, status = 'accepted', authResults = {}, messageId = null, inReplyTo = null, references = [], recipient }) {
        const id = randomUUID();
        const eventId = randomUUID();
        const inserted = await client.query(`INSERT INTO postry_inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,
      raw_mime,status,auth_results,message_id_header,in_reply_to,references_json)
      SELECT $1,$2,$3,id,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13::jsonb FROM postry_mailboxes
      WHERE id=$14 AND tenant_id=$2 AND project_id=$3 RETURNING id`, [id, tenantId, projectId, envelopeFrom, subject,
            this.vault.seal(text, encryptionContext('inbound_messages', id, 'text_body', tenantId, projectId)),
            this.vault.seal(html, encryptionContext('inbound_messages', id, 'html_body', tenantId, projectId)),
            this.vault.sealBytes(rawMime, encryptionContext('inbound_messages', id, 'raw_mime', tenantId, projectId)), status, JSON.stringify(authResults), messageId, inReplyTo,
            JSON.stringify(references), mailboxId]);
        if (!inserted.rowCount)
            throw httpError('mailbox not found', 404);
        const payload = { id: eventId, type: 'inbound.received', createdAt: timestamp(), data: { mailboxId, status, ...(recipient ? { recipient, authResults } : {}) } };
        await client.query('INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload) VALUES($1,$2,$3,$4,$5::jsonb)', [eventId, tenantId, projectId, 'inbound.received', JSON.stringify(payload)]);
        return { id, mailboxId, status };
    }
    async listenSmtp({ host = '127.0.0.1', port = 0, maxMessageBytes = MAX_MESSAGE_BYTES, maxMessagesPerMinutePerIp = 100, maxConnectionsPerIp = 25, key, cert, requireTls = false, domainAuth = {}, onError } = {}) {
        if (!['127.0.0.1', '::1', 'localhost'].includes(host))
            throw new Error('PostgresStore SMTP listener is restricted to loopback');
        assertSmtpOptions({ maxMessageBytes, maxMessagesPerMinutePerIp, key, cert });
        return startInboundSmtp({ host, port, key, cert, requireTls, maxMessageBytes, maxMessagesPerMinutePerIp, maxConnectionsPerIp, domainAuth, onError,
            listeners: this.listeners,
            findRecipient: async (address) => (await this.pool.query(`SELECT id FROM postry_mailboxes WHERE lower(address)=$1
        UNION ALL SELECT mailbox_id AS id FROM postry_mailbox_aliases WHERE lower(address)=$1 LIMIT 2`, [address])).rowCount ?? 0,
            countMessage: (ip) => this.#countSmtpMessage(ip),
            store: (delivery) => this.#receive(delivery),
        });
    }
    async #countSmtpMessage(scope) {
        const time = Date.now();
        const { rows: [{ count }] } = await this.pool.query(`INSERT INTO postry_smtp_rate_limits AS current(scope,window_start,count) VALUES($1,$2,1)
      ON CONFLICT(scope) DO UPDATE SET
        window_start=CASE WHEN $2-current.window_start<60000 THEN current.window_start ELSE $2 END,
        count=CASE WHEN $2-current.window_start<60000 THEN current.count+1 ELSE 1 END
      RETURNING count`, [scope, time]);
        if (count === 1)
            await this.pool.query('DELETE FROM postry_smtp_rate_limits WHERE window_start<$1', [time - 60_000]);
        return count;
    }
    // All recipients of one SMTP transaction are stored together or not at all.
    async #receive({ raw, content, envelopeFrom, recipients, status, authResults, report }) {
        await this.#transaction(async (client) => {
            const targets = [];
            for (const recipient of recipients) {
                const matches = await client.query(`SELECT id,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_mailboxes WHERE lower(address)=$1
          UNION ALL SELECT m.id,m.tenant_id AS "tenantId",m.project_id AS "projectId" FROM postry_mailbox_aliases a
          JOIN postry_mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=$1 LIMIT 2`, [recipient]);
                if (matches.rowCount !== 1)
                    throw Object.assign(new Error('recipient no longer exists'), { responseCode: 451 });
                targets.push({ ...matches.rows[0], recipient });
            }
            // Lock every affected project, always in the same order, so that concurrent deliveries cannot overshoot a quota or deadlock.
            for (const [tenantId, projectId] of [...new Set(targets.map((t) => JSON.stringify([t.tenantId, t.projectId])))].sort().map((value) => JSON.parse(value))) {
                await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [tenantId, projectId]);
            }
            for (const { id: mailboxId, tenantId, projectId, recipient } of targets) {
                const stored = await this.#storedBytes(client, tenantId, projectId);
                if (stored + this.vault.sealBytes(raw, encryptionContext('inbound_messages', mailboxId, 'raw_mime', tenantId, projectId)).length > this.limits.storedBytes) {
                    throw Object.assign(new Error('mailbox storage is full'), { responseCode: 452 });
                }
                await this.storeInbound({ ...content, tenantId, projectId, mailboxId, envelopeFrom, rawMime: raw, status, authResults, recipient, _client: client });
                await this.#applyDsn(client, report, tenantId, projectId);
            }
        });
    }
    async #storedBytes(client, tenantId, projectId) {
        const { rows: [{ used }] } = await client.query(`SELECT coalesce(sum(octet_length(raw_mime)),0)::bigint AS used FROM postry_inbound_messages
      WHERE tenant_id=$1 AND project_id=$2`, [tenantId, projectId]);
        return Number(used);
    }
    startWorker({ workerId = randomUUID(), pollIntervalMs = 250, leaseMs = 30_000, onError = () => { } } = {}) {
        if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10 || pollIntervalMs > 60_000)
            throw httpError('pollIntervalMs is invalid');
        let stopped = false;
        let timer;
        let inFlight = null;
        const worker = { close: async () => { stopped = true; clearTimeout(timer); this.workers.delete(worker); await inFlight; } };
        const tick = async () => {
            if (stopped)
                return;
            inFlight = (async () => {
                if (Date.now() - this.revalidatedAt >= 60 * 60 * 1000) {
                    this.revalidatedAt = Date.now();
                    await this.revalidateDomains();
                }
                for (let processed = 0; processed < 50 && !stopped; processed += 1) {
                    const job = await this.claimMessage({ workerId, leaseMs });
                    if (!job)
                        break;
                    if (this.smtpTransport)
                        await this.deliverClaimed(job);
                    else
                        await this.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
                }
                if (!stopped)
                    await this.dispatchEvents();
            })().catch((error) => {
                try {
                    onError({ code: safeCode(error, 'worker_error') });
                }
                catch { }
            });
            await inFlight;
            inFlight = null;
            if (!stopped)
                timer = setTimeout(tick, pollIntervalMs);
        };
        this.workers.add(worker);
        tick();
        return worker;
    }
    async listMailboxMessages({ apiKey, mailboxId, limit = 50, before, beforeId } = {}) {
        const owner = await this.#require(apiKey, 'read');
        validateLimit(limit);
        const { time, id } = pageCursor(before, beforeId);
        const mailbox = await this.pool.query('SELECT 1 FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3', [mailboxId, owner.tenantId, owner.projectId]);
        if (!mailbox.rowCount)
            throw httpError('mailbox not found', 404);
        const result = await this.pool.query(`SELECT id,envelope_from AS "from",subject,text_body AS text,html_body AS html,status,auth_results AS "authResults",
      message_id_header AS "messageId",in_reply_to AS "inReplyTo",references_json AS "references",created_at AS "createdAt"
      FROM postry_inbound_messages WHERE mailbox_id=$1 AND tenant_id=$2 AND project_id=$3 AND ($5::timestamptz IS NULL OR created_at<$5 OR (created_at=$5 AND id::text COLLATE "C"<$6)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $4`, [mailboxId, owner.tenantId, owner.projectId, limit, time, id]);
        return result.rows.map((row) => this.#openBodies(row, 'inbound_messages', row.id, owner.tenantId, owner.projectId));
    }
    async listThreads({ apiKey, mailboxId, limit = 50 } = {}) {
        validateLimit(limit);
        return groupThreads(await this.listMailboxMessages({ apiKey, mailboxId, limit: 100 }), limit);
    }
    async listEvents({ apiKey, limit = 50, before, beforeId } = {}) {
        const owner = await this.#require(apiKey, 'read');
        validateLimit(limit);
        const { time, id } = pageCursor(before, beforeId);
        const result = await this.pool.query(`SELECT id,event_type AS type,payload,created_at AS "createdAt" FROM postry_events
      WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
        return result.rows;
    }
    async send(input) {
        const owner = await this.#require(input?.apiKey, 'send');
        const message = { ...validateMessage(input), idempotencyKey: validateIdempotencyKey(input.idempotencyKey) };
        await this.#requireVerifiedDomain(owner, message.from, 'sender');
        const hash = payloadHash(message);
        const client = await this.pool.connect();
        const id = randomUUID();
        const jobId = randomUUID();
        try {
            await client.query('BEGIN');
            if (message.idempotencyKey) {
                const existing = await client.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
          WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, message.idempotencyKey]);
                if (existing.rowCount) {
                    if (existing.rows[0].payloadHash !== hash)
                        throw httpError('idempotency key was already used with a different payload', 409);
                    await client.query('COMMIT');
                    return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
                }
            }
            await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
            const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
        WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
            if (pending.rows[0].count >= this.maxPendingJobs)
                throw httpError('PostgreSQL queue is full', 503);
            await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash)
        VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued',$9,$10)`, [id, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject,
                this.vault.seal(message.text, encryptionContext('messages', id, 'text_body', owner.tenantId, owner.projectId)),
                this.vault.seal(message.html, encryptionContext('messages', id, 'html_body', owner.tenantId, owner.projectId)), message.idempotencyKey, hash]);
            await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status)
        VALUES($1,$2,$3,$4::jsonb,'queued')`, [jobId, owner.tenantId, owner.projectId, JSON.stringify({ messageId: id })]);
            const eventId = randomUUID();
            const event = { id: eventId, type: 'message.queued', createdAt: timestamp(), data: { messageId: id } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [eventId, owner.tenantId, owner.projectId, id, event.type, JSON.stringify(event)]);
            await client.query('COMMIT');
            return { id, status: 'queued', duplicate: false };
        }
        catch (error) {
            await client.query('ROLLBACK');
            if (error.code === '23505' && message.idempotencyKey) {
                const existing = await this.pool.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
          WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, message.idempotencyKey]);
                if (existing.rowCount && existing.rows[0].payloadHash === hash)
                    return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
                if (existing.rowCount)
                    throw httpError('idempotency key was already used with a different payload', 409);
            }
            throw error;
        }
        finally {
            client.release();
        }
    }
    async listMessages({ apiKey, limit = 50, before, beforeId } = {}) {
        const owner = await this.#require(apiKey, 'read');
        validateLimit(limit);
        const { time, id } = pageCursor(before, beforeId);
        const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,status,created_at AS "createdAt"
      FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
        return result.rows;
    }
    async getMessage({ apiKey, id }) {
        const owner = await this.#require(apiKey, 'read');
        const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,status,
      created_at AS "createdAt" FROM postry_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`, [String(id), owner.tenantId, owner.projectId]);
        if (!result.rowCount)
            throw httpError('message not found', 404);
        return this.#openBodies(result.rows[0], 'messages', result.rows[0].id, owner.tenantId, owner.projectId);
    }
    async claimMessage(options = {}) {
        const job = await this.queue.claim({ ...options, onExhausted: async (client, dead) => {
                const scope = [dead.tenant_id, dead.project_id, dead.payload.messageId];
                // Anything that was mid-transmission may have been delivered.
                await client.query(`UPDATE postry_messages m SET status=CASE WHEN EXISTS (SELECT 1 FROM postry_delivery_recipients r WHERE r.message_id=m.id
        AND r.status IN ('sending','delivery_uncertain')) THEN 'delivery_uncertain' ELSE 'failed' END WHERE m.tenant_id=$1 AND m.project_id=$2 AND m.id=$3`, scope);
                await client.query(`UPDATE postry_delivery_recipients SET status='delivery_uncertain' WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='sending'`, scope);
                const { rows: [message] } = await client.query('SELECT status FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND id=$3', scope);
                const id = randomUUID();
                const event = { id, type: `message.${message.status}`, createdAt: timestamp(), data: { messageId: dead.payload.messageId, status: message.status, code: 'lease_expired' } };
                await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [id, ...scope, event.type, JSON.stringify(event)]);
            } });
        if (!job)
            return null;
        const result = await this.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
      FROM postry_messages WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [job.payload.messageId, job.tenant_id, job.project_id]);
        if (!result.rowCount) {
            await this.queue.fail({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId,
                errorCode: 'message_missing', retryDelayMs: 0 });
            throw new Error('queued message payload could not be found in its tenant/project scope');
        }
        return { ...job, attempts: job.attempts, leaseMs: options.leaseMs ?? 30_000,
            message: this.#openBodies(result.rows[0], 'messages', result.rows[0].id, job.tenant_id, job.project_id) };
    }
    async deliverNext(options = {}) {
        if (!this.smtpTransport)
            throw new Error('smtpTransport must be configured to deliver PostgreSQL jobs');
        const job = await this.claimMessage(options);
        if (!job)
            return null;
        return this.deliverClaimed(job);
    }
    async deliverClaimed(job) {
        let heartbeatError = null;
        const leaseMs = job.leaseMs ?? 30_000;
        const heartbeat = setInterval(() => {
            this.pool.query(`UPDATE postry_jobs SET lease_expires_at=clock_timestamp()+($1 * interval '1 millisecond')
        WHERE id=$2 AND tenant_id=$3 AND project_id=$4 AND status='processing' AND lease_owner=$5`, [leaseMs, job.id, job.tenant_id, job.project_id, job.workerId]).catch((error) => { heartbeatError = error; });
        }, Math.max(50, Math.floor(leaseMs / 3)));
        heartbeat.unref?.();
        try {
            return await this.#deliverClaimedWithLease({ ...job, leaseHeartbeatError: () => heartbeatError });
        }
        finally {
            clearInterval(heartbeat);
        }
    }
    async #dsnKey() {
        this.dsnSecret ??= (await this.pool.query("SELECT value FROM postry_instance_secrets WHERE name='dsn'")).rows[0].value;
        return this.dsnSecret;
    }
    async #applyDsn(client, report, tenantId, projectId) {
        if (!report || !matchesReference(await this.#dsnKey(), report))
            return;
        const scope = [tenantId, projectId, report.messageId];
        const known = await client.query(`SELECT 1 FROM postry_delivery_recipients WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND lower(recipient)=$4 FOR UPDATE`, [...scope, report.recipient]);
        const outcome = DSN_OUTCOMES[report.action];
        if (!known.rowCount || !outcome)
            return;
        const inserted = await client.query(`INSERT INTO postry_dsn_reports(report_hash,tenant_id,project_id,message_id,recipient,action)
      VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, [createHash('sha256').update(JSON.stringify([tenantId, projectId, report])).digest('hex'), ...scope, report.recipient, report.action]);
        if (!inserted.rowCount)
            return;
        if (outcome.recipient) {
            await client.query(`UPDATE postry_delivery_recipients SET status=$5,response_code=$6,updated_at=clock_timestamp()
        WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND lower(recipient)=$4`, [...scope, report.recipient, outcome.recipient, report.responseCode]);
            const status = statusAfterReport(report.action, await this.#recipientRows(client, scope));
            if (status)
                await client.query('UPDATE postry_messages SET status=$4 WHERE tenant_id=$1 AND project_id=$2 AND id=$3', [...scope, status]);
        }
        const id = randomUUID();
        const data = { messageId: report.messageId, recipient: report.recipient, responseCode: report.responseCode, dsnStatus: report.status };
        await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [id, ...scope, outcome.event, JSON.stringify({ id, type: outcome.event, createdAt: timestamp(), data })]);
    }
    async #deliverClaimedWithLease(job) {
        const { tenant_id: tenantId, project_id: projectId, messageId } = { ...job, messageId: job.payload.messageId };
        for (const recipient of job.message.to) {
            await this.pool.query(`INSERT INTO postry_delivery_recipients(tenant_id,project_id,message_id,recipient,status)
        VALUES($1,$2,$3,$4,'queued') ON CONFLICT(tenant_id,project_id,message_id,recipient) DO NOTHING`, [tenantId, projectId, messageId, recipient]);
        }
        const scope = [tenantId, projectId, messageId];
        const event = (type, data) => this.#recordEvent({ tenantId, projectId, messageId, type, data: { messageId, ...data } });
        const setRecipient = (recipient, status, code = null, attempted = 1) => this.pool.query(`UPDATE postry_delivery_recipients
      SET status=$4,response_code=$5,attempts=attempts+$6,updated_at=clock_timestamp()
      WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND recipient=$7`, [...scope, status, code, attempted, recipient]);
        // A row still marked sending belongs to a worker that died mid-transmission: never resend it blindly.
        const interrupted = await this.pool.query(`UPDATE postry_delivery_recipients SET status='delivery_uncertain',updated_at=clock_timestamp()
      WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='sending'`, scope);
        if (interrupted.rowCount)
            await event('delivery.uncertain', { reason: 'worker_interrupted' });
        const pending = await this.pool.query(`SELECT recipient FROM postry_delivery_recipients
      WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='queued' ORDER BY recipient`, scope);
        const outcome = await attemptDelivery({
            transport: this.smtpTransport, message: job.message, messageId, reference: messageReference(await this.#dsnKey(), messageId), recipients: pending.rows.map((row) => row.recipient),
            markSending: async (list) => {
                if (job.leaseHeartbeatError?.())
                    throw Object.assign(new Error('SMTP delivery lease could not be renewed'), { code: 'LEASE_RENEWAL_FAILED' });
                for (const recipient of list)
                    await setRecipient(recipient, 'sending', null, 0);
            },
            markAccepted: async (recipient) => { await setRecipient(recipient, 'accepted', 250); await event('delivery.accepted', { recipient, responseCode: 250 }); },
        });
        for (const item of outcome.rejected) {
            await setRecipient(item.recipient, item.permanent ? 'bounced' : 'queued', item.code);
            await event(item.permanent ? 'delivery.bounced' : 'delivery.deferred', { recipient: item.recipient, responseCode: item.code });
        }
        for (const recipient of outcome.uncertain) {
            await setRecipient(recipient, 'delivery_uncertain');
            await event('delivery.uncertain', { recipient });
        }
        return this.#settleDelivery(job, scope, outcome);
    }
    async #recipientRows(client, scope) {
        const { rows } = await client.query('SELECT status,count(*)::integer AS count FROM postry_delivery_recipients WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 GROUP BY status', scope);
        return rows;
    }
    async #settleDelivery(job, scope, { accepted, rejected, errorCode }) {
        const [tenantId, projectId, messageId] = scope;
        const result = (status) => ({ id: messageId, status, accepted, rejected, ...(errorCode ? { errorCode } : {}) });
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            const owned = await client.query(`SELECT created_at AS "createdAt",attempts FROM postry_jobs WHERE id=$1 AND tenant_id=$2 AND project_id=$3
        AND status='processing' AND lease_owner=$4 AND lease_expires_at>clock_timestamp() FOR UPDATE`, [job.id, tenantId, projectId, job.workerId]);
            if (!owned.rowCount) {
                await client.query('ROLLBACK');
                return result('lease_lost');
            }
            let counts = recipientCounts(await this.#recipientRows(client, scope));
            if (counts.queued) {
                const exhausted = retriesExhausted({ attempts: job.attempts, createdAt: owned.rows[0].createdAt,
                    maxAttempts: this.smtpTransport.maxAttempts ?? this.maxAttempts, retryWindowMs: this.retryWindowMs });
                if (!exhausted) {
                    await client.query(`UPDATE postry_jobs SET status='queued',available_at=clock_timestamp()+($2 * interval '1 millisecond'),
            lease_owner=NULL,lease_expires_at=NULL,last_error_code='smtp_delivery_failure' WHERE id=$1`, [job.id, deliveryRetryDelay(this.smtpTransport, job.attempts)]);
                    await client.query("UPDATE postry_messages SET status='queued' WHERE tenant_id=$1 AND project_id=$2 AND id=$3", scope);
                    await client.query('COMMIT');
                    return result('queued');
                }
                await client.query(`UPDATE postry_delivery_recipients SET status='bounced',updated_at=clock_timestamp()
          WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='queued'`, scope);
                counts = recipientCounts(await this.#recipientRows(client, scope));
            }
            const status = finalStatus(counts);
            const jobStatus = status === 'delivery_uncertain' ? 'delivery_uncertain' : counts.accepted ? 'completed' : 'failed';
            await client.query(`UPDATE postry_jobs SET status=$2,completed_at=clock_timestamp(),lease_owner=NULL,lease_expires_at=NULL,last_error_code=$3 WHERE id=$1`, [job.id, jobStatus, jobStatus === 'completed' ? null : `smtp_${jobStatus === 'failed' ? 'permanent_failure' : 'delivery_uncertain'}`]);
            await client.query('UPDATE postry_messages SET status=$4 WHERE tenant_id=$1 AND project_id=$2 AND id=$3', [...scope, status]);
            const stored = { id: randomUUID(), type: `message.${status}`, createdAt: timestamp(), data: { messageId, status, ...(errorCode ? { code: errorCode } : {}) } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [stored.id, tenantId, projectId, messageId, stored.type, JSON.stringify(stored)]);
            await client.query('COMMIT');
            return result(status);
        }
        catch (error) {
            await client.query('ROLLBACK');
            throw error;
        }
        finally {
            client.release();
        }
    }
    // Operator decision for a delivery whose outcome the peer never confirmed.
    async resolveDelivery({ apiKey, id, action } = {}) {
        const owner = await this.#require(apiKey, 'send');
        const target = validateResolution(action);
        const scope = [owner.tenantId, owner.projectId, String(id)];
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            const message = await client.query('SELECT status FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3 FOR UPDATE', scope);
            if (!message.rowCount)
                throw httpError('message not found', 404);
            if (message.rows[0].status !== 'delivery_uncertain')
                throw httpError('message has no uncertain delivery', 409);
            await client.query(`UPDATE postry_delivery_recipients SET status=$4,updated_at=clock_timestamp()
        WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='delivery_uncertain'`, [...scope, target]);
            const status = action === 'retry' ? 'queued' : finalStatus(recipientCounts(await this.#recipientRows(client, scope)));
            await client.query(action === 'retry'
                ? `UPDATE postry_jobs SET status='queued',attempts=0,created_at=clock_timestamp(),available_at=clock_timestamp(),completed_at=NULL,last_error_code=NULL
          WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId'=$3`
                : `UPDATE postry_jobs SET status='completed',completed_at=clock_timestamp(),last_error_code=NULL WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId'=$3`, scope);
            await client.query('UPDATE postry_messages SET status=$4 WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', [...scope, status]);
            const stored = { id: randomUUID(), type: 'delivery.resolved', createdAt: timestamp(), data: { messageId: scope[2], action, status } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [stored.id, owner.tenantId, owner.projectId, scope[2], stored.type, JSON.stringify(stored)]);
            await client.query('COMMIT');
            return { id: scope[2], status };
        }
        catch (error) {
            await client.query('ROLLBACK');
            throw error;
        }
        finally {
            client.release();
        }
    }
    // Local capture reaches the recipients that are mailboxes of the sending project; it never crosses projects.
    async #deliverToLocalMailboxes(client, { tenantId, projectId }, row) {
        const message = { from: row.from, to: row.to, subject: row.subject,
            text: this.vault.open(row.textBody, encryptionContext('messages', row.id, 'text_body', tenantId, projectId)),
            html: this.vault.open(row.htmlBody, encryptionContext('messages', row.id, 'html_body', tenantId, projectId)) };
        const rawMime = Buffer.from(createMimeMessage(message, { messageId: row.id }));
        const storedMimeBytes = this.vault.sealBytes(rawMime, encryptionContext('inbound_messages', row.id, 'raw_mime', tenantId, projectId)).length;
        const { rows: boxes } = await client.query(`SELECT id FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND lower(address)=ANY($3)
      UNION SELECT mailbox_id FROM postry_mailbox_aliases WHERE tenant_id=$1 AND project_id=$2 AND lower(address)=ANY($3)`, [tenantId, projectId, row.to.map((value) => value.toLowerCase())]);
        for (const { id } of boxes) {
            if (await this.#storedBytes(client, tenantId, projectId) + storedMimeBytes > this.limits.storedBytes)
                break;
            await this.storeInbound({ tenantId, projectId, mailboxId: id, envelopeFrom: row.from, subject: row.subject, text: message.text, html: message.html,
                rawMime, messageId: `<${row.id}@postry.local>`, _client: client });
        }
    }
    async completeMessage({ tenantId, projectId, jobId, workerId, status = 'captured_local' }) {
        if (!['captured_local', 'accepted_by_smtp', 'partial_bounce', 'bounced'].includes(status))
            throw httpError('status is invalid');
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            // Serialize project quota checks for local captures before changing job state.
            if (status === 'captured_local') {
                await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [tenantId, projectId]);
            }
            const result = await client.query(`UPDATE postry_jobs SET status='completed',completed_at=clock_timestamp(),lease_owner=NULL,
        lease_expires_at=NULL,last_error_code=NULL WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND status='processing'
        AND lease_owner=$4 AND lease_expires_at>clock_timestamp() RETURNING payload`, [jobId, tenantId, projectId, workerId]);
            if (!result.rowCount) {
                await client.query('ROLLBACK');
                return false;
            }
            const updated = await client.query(`UPDATE postry_messages SET status=$1 WHERE id=$2 AND tenant_id=$3 AND project_id=$4
        RETURNING id,from_address AS "from",to_json AS "to",subject,text_body AS "textBody",html_body AS "htmlBody"`, [status, result.rows[0].payload.messageId, tenantId, projectId]);
            if (!updated.rowCount)
                throw new Error('completed PostgreSQL job has no scoped message');
            if (status === 'captured_local')
                await this.#deliverToLocalMailboxes(client, { tenantId, projectId }, updated.rows[0]);
            const eventId = randomUUID();
            const type = status === 'captured_local' ? 'message.captured_local' : `message.${status}`;
            const event = { id: eventId, type, createdAt: timestamp(), data: { messageId: result.rows[0].payload.messageId, status } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [eventId, tenantId, projectId, result.rows[0].payload.messageId, type, JSON.stringify(event)]);
            await client.query('COMMIT');
            return true;
        }
        catch (error) {
            await client.query('ROLLBACK');
            throw error;
        }
        finally {
            client.release();
        }
    }
    async failMessage({ tenantId, projectId, jobId, workerId, errorCode = 'processing_failed', retryDelayMs = 1000, maxAttempts = this.maxAttempts, terminalStatus = 'failed' }) {
        if (!/^[a-z0-9_]{1,50}$/.test(errorCode))
            throw httpError('errorCode is invalid');
        if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000)
            throw httpError('retryDelayMs is invalid');
        if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100)
            throw httpError('maxAttempts is invalid');
        if (!['failed', 'bounced'].includes(terminalStatus))
            throw httpError('terminalStatus is invalid');
        const client = await this.pool.connect();
        try {
            await client.query('BEGIN');
            const result = await client.query(`UPDATE postry_jobs SET
        status=CASE WHEN attempts>=$1 OR created_at<=clock_timestamp()-($8 * interval '1 millisecond') THEN 'failed' ELSE 'queued' END,
        available_at=clock_timestamp()+($2 * interval '1 millisecond'),last_error_code=$3,lease_owner=NULL,lease_expires_at=NULL,
        completed_at=CASE WHEN attempts>=$1 OR created_at<=clock_timestamp()-($8 * interval '1 millisecond') THEN clock_timestamp() ELSE NULL END
        WHERE id=$4 AND tenant_id=$5 AND project_id=$6 AND status='processing' AND lease_owner=$7
          AND lease_expires_at>clock_timestamp() RETURNING status,attempts,payload`, [maxAttempts, retryDelayMs, errorCode, jobId, tenantId, projectId, workerId, this.retryWindowMs]);
            if (!result.rowCount) {
                await client.query('ROLLBACK');
                return null;
            }
            if (result.rows[0].status === 'failed') {
                const updated = await client.query(`UPDATE postry_messages SET status=$4
          WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [result.rows[0].payload.messageId, tenantId, projectId, terminalStatus]);
                if (!updated.rowCount)
                    throw new Error('failed PostgreSQL job has no scoped message');
                const eventId = randomUUID();
                const eventType = terminalStatus === 'bounced' ? 'message.bounced' : 'message.failed';
                const event = { id: eventId, type: eventType, createdAt: timestamp(), data: { messageId: result.rows[0].payload.messageId, errorCode } };
                await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [eventId, tenantId, projectId, result.rows[0].payload.messageId, eventType, JSON.stringify(event)]);
            }
            await client.query('COMMIT');
            return { status: result.rows[0].status, attempts: result.rows[0].attempts };
        }
        catch (error) {
            await client.query('ROLLBACK');
            throw error;
        }
        finally {
            client.release();
        }
    }
    // Claim rows briefly, then perform HTTP without holding a database transaction.
    async dispatchEvents({ limit = 20, nowMs = Date.now() } = {}) {
        if (!this.webhook)
            return 0;
        if (!Number.isInteger(limit) || limit < 1 || limit > 100)
            throw httpError('limit must be from 1 to 100');
        const leaseOwner = randomUUID();
        // The current batch is posted sequentially and each request can take five seconds.
        const leaseUntil = new Date(nowMs + (limit * 5_000) + 30_000).toISOString();
        const rows = await this.#transaction(async (client) => {
            const claimed = await client.query(`WITH due AS (
          SELECT id FROM postry_events
          WHERE tenant_id=$1 AND project_id=$2 AND (
            (webhook_status='queued' AND webhook_available_at<$7) OR
            (webhook_status='sending' AND webhook_lease_until<=$3))
          ORDER BY created_at LIMIT $4 FOR UPDATE SKIP LOCKED
        )
        UPDATE postry_events AS event SET webhook_status='sending',webhook_lease_owner=$5,webhook_lease_until=$6
        FROM due WHERE event.id=due.id
        RETURNING event.id,event.payload::text AS body,event.webhook_attempts AS attempts`, 
            // PostgreSQL stamps microseconds and Date only milliseconds: everything inside the current millisecond is due.
            [this.webhook.tenantId, this.webhook.projectId, new Date(nowMs).toISOString(), limit, leaseOwner, leaseUntil, new Date(nowMs + 1).toISOString()]);
            return claimed.rows;
        });
        let delivered = 0;
        for (const event of rows) {
            const ok = await postWebhook(this.webhook, event.id, event.body);
            const attempts = event.attempts + 1;
            const status = ok ? 'sent' : attempts >= (this.webhook.maxAttempts ?? 5) ? 'failed' : 'queued';
            const updated = await this.pool.query(`UPDATE postry_events SET webhook_status=$3,webhook_attempts=$4,webhook_available_at=$5,
        webhook_lease_owner=NULL,webhook_lease_until=NULL WHERE id=$1 AND webhook_status='sending' AND webhook_lease_owner=$2`, [event.id, leaseOwner, status, attempts, new Date(nowMs + (ok ? 0 : webhookRetryDelay(attempts))).toISOString()]);
            if (ok && updated.rowCount)
                delivered += 1;
        }
        return delivered;
    }
    async queueStats({ apiKey } = {}) {
        const owner = await this.#require(apiKey, 'read');
        return this.queue.stats(owner);
    }
    listenApi({ host = '127.0.0.1', port = 0 } = {}) {
        if (!['127.0.0.1', '::1', 'localhost'].includes(host))
            throw new Error('PostgreSQL API can only bind to loopback in this release');
        const server = createApiServer(this, { mode: 'postgres', authorize: async (apiKey) => Boolean(await this.#authenticate(apiKey)) });
        return listenServer(server, { host, port }, this.listeners);
    }
    listen(options) { return this.listenApi(options); }
    async close() {
        await Promise.all([...this.workers].map((worker) => worker.close()));
        await Promise.all([...this.listeners].map((close) => close()));
        this.pool.removeListener('error', this.onPoolError);
        if (this.ownsPool)
            await this.pool.end();
    }
}
