// PostgreSQL: what every operation needs: authentication, ownership, quotas and transactions.
import type { ScanVerdict } from '../mailbox-rules.js';
import { createHash, randomUUID } from 'node:crypto';
import type { Route } from '../connections.js';
import type { PoolClient, Queryable } from 'pg';
import { forbidden, limitReached, requireAllowedSender } from '../access.js';
import { domainOfAddress } from '../domain-verification.js';
import type { QueueJob } from '../postgres-queue.js';
import { httpError } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { Limits, Scope, KeyRestrictions } from '../../types/common.js';
import type { PostgresStore } from '../postgres-store.js';

export interface Owner { tenantId: string; projectId: string; keyId?: string; restrictions?: KeyRestrictions }

export interface EventInput extends Owner { messageId?: string | null; type: string; data: unknown }

export interface InboundInput extends Owner {
  mailboxId: string; envelopeFrom?: string | null; subject?: string; text?: string; html?: string; rawMime: Buffer; status?: string;
  sender?: string | null; scan?: ScanVerdict; authResults?: unknown; messageId?: string | null; inReplyTo?: string | null; references?: string[]; recipient?: string;
}

export type ClaimedJob = QueueJob & { attempts: number; workerId: string; leaseMs: number; message: any };

export const timestamp = () => new Date().toISOString();

export const keyDigest = (secret: string) => createHash('sha256').update(secret).digest('hex');

export function assertInteger(name: string, value: number, min: number, max: number): void {
  if (!Number.isInteger(value) || value < min || value > max) throw new RangeError(`${name} must be from ${min} to ${max}`);
}

export async function authenticate(store: PostgresStore, apiKey: unknown, scope?: Scope): Promise<Owner | null> {
  if (typeof apiKey !== 'string' || apiKey.length < 20 || apiKey.length > 256) return null;
  const result = await store.pool.query(`SELECT id AS "keyId",tenant_id AS "tenantId",project_id AS "projectId",scopes,restrictions FROM postry_api_keys
    WHERE digest=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())`, [keyDigest(apiKey)]);
  const key = result.rows[0];
  if (!key) return null;
  if (scope && !key.scopes.split(',').includes(scope)) throw forbidden(scope);
  return { tenantId: key.tenantId, projectId: key.projectId, keyId: key.keyId, restrictions: key.restrictions };
}

export function openBodies(store: PostgresStore, row: any, table: string, id: string = row.id, tenantId: string = row.tenant_id ?? row.tenantId, projectId: string = row.project_id ?? row.projectId): any {
  return { ...row,
    text: store.vault.open(row.text, encryptionContext(table, id, 'text_body', tenantId, projectId)),
    html: store.vault.open(row.html, encryptionContext(table, id, 'html_body', tenantId, projectId)) };
}

export async function requireOwner(store: PostgresStore, apiKey: string | undefined, scope: Scope): Promise<Owner> {
  const owner = await authenticate(store, apiKey, scope);
  if (!owner) throw httpError('unauthorized', 401);
  return owner;
}

export async function transaction<T>(store: PostgresStore, work: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await store.pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error: any) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}

// Locking the project row serializes the count with the insert that follows it.
export async function assertRoom(store: PostgresStore, client: PoolClient, table: string, resource: keyof Limits, owner: Owner): Promise<void> {
  await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
  const { rows: [{ count }] } = await client.query(`SELECT count(*)::integer AS count FROM ${table} WHERE tenant_id=$1 AND project_id=$2`,
    [owner.tenantId, owner.projectId]);
  if (count >= store.limits[resource]) throw limitReached(resource);
}

export async function deleteOne(store: PostgresStore, apiKey: string | undefined, scope: Scope, sql: string, value: unknown, resource: string) {
  const owner = await requireOwner(store, apiKey, scope);
  const result = await store.pool.query(sql, [owner.tenantId, owner.projectId, String(value)]);
  if (!result.rowCount) throw httpError(`${resource} not found`, 404);
  return { deleted: true };
}

// Only an explicit providerSending lets a connected account carry mail.
export async function senderRoute(store: PostgresStore, { tenantId, projectId }: Owner, from: string, client: Queryable = store.pool): Promise<Route | undefined> {
  if (!store.providerSending) return undefined;
  return (await client.query("SELECT provider,account FROM postry_provider_connections WHERE tenant_id=$1 AND project_id=$2 AND account=$3 AND status='active' AND provider<>'imap' ORDER BY created_at,id LIMIT 1",
    [tenantId, projectId, from.toLowerCase()])).rows[0];
}

export async function requireVerifiedDomain(store: PostgresStore, owner: Owner, value: string, resource: string, client: Queryable = store.pool): Promise<void> {
  if (resource === 'sender') requireAllowedSender(owner.restrictions ?? {}, value);
  // Mail for a connected account leaves only through that account's server, which decides what it may send as; Postry never signs it.
  if (resource === 'sender' && await senderRoute(store, owner, value, client)) return;
  const domain = domainOfAddress(value);
  const result = await client.query(`SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND tenant_id=$2
    AND project_id=$3 AND verified_at IS NOT NULL`, [domain, owner.tenantId, owner.projectId]);
  if (!result.rowCount) throw httpError(`${resource} domain has not been verified for this project`, 403);
}

export async function recordEvent(store: PostgresStore, { tenantId, projectId, messageId = null, type, data }: EventInput): Promise<void> {
  const id = randomUUID();
  const payload = { id, type, createdAt: timestamp(), data };
  await store.pool.query(`INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload)
    VALUES($1,$2,$3,$4,$5,$6::jsonb)`, [id, tenantId, projectId, messageId, type, JSON.stringify(payload)]);
}
