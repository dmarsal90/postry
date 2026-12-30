// PostgreSQL: what an operator asks for over the API: keys, deliveries, metrics and readiness.
import { normalizeRestrictions } from '../access.js';
import { httpError, pageCursor, validateLimit } from '../rules.js';
import type { CreateKeyInput, DeliveryPaging, Keyed, ById, Paging } from '../../types/common.js';
import { requireOwner } from './context.js';
import * as accountsOps from './accounts.js';
import type { PostgresStore } from '../postgres-store.js';

// For what outlives the request, new keys and webhooks: the key must not be narrower than what it creates, nor expire before it.
export async function keyAdmin(store: PostgresStore, apiKey: string | undefined) {
  const owner = await requireOwner(store, apiKey, 'manage');
  await requireOwner(store, apiKey, 'read');
  await requireOwner(store, apiKey, 'send');
  const { rows: [key] } = await store.pool.query('SELECT expires_at FROM postry_api_keys WHERE id=$1', [owner.keyId]);
  if (key?.expires_at || Object.keys(owner.restrictions ?? {}).length) throw httpError('this needs an unrestricted key without expiry', 403);
  return { tenantId: owner.tenantId, projectId: owner.projectId };
}

export async function listKeys(store: PostgresStore, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const owner = await requireOwner(store, apiKey, 'manage');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const { rows } = await store.pool.query(`SELECT id,name,scopes,restrictions,created_at AS "createdAt",expires_at AS "expiresAt",revoked_at AS "revokedAt" FROM postry_api_keys
    WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR date_trunc('milliseconds',created_at)<$4 OR (date_trunc('milliseconds',created_at)=$4 AND id COLLATE "C"<$5))
    ORDER BY date_trunc('milliseconds',created_at) DESC, id COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
  return rows.map(({ scopes, restrictions, ...row }) => ({ ...row, scopes: scopes.split(','), ...normalizeRestrictions(restrictions) }));
}

export async function issueKey(store: PostgresStore, { apiKey, name, scopes, expiresAt, allowedSenders, allowedIps }: CreateKeyInput) {
  return accountsOps.createApiKey(store, { ...await keyAdmin(store, apiKey), name, scopes, expiresAt, allowedSenders, allowedIps });
}

export async function rotateKey(store: PostgresStore, { apiKey, id }: ById) {
  return accountsOps.rotateApiKey(store, { ...await keyAdmin(store, apiKey), keyId: String(id) });
}

export async function revokeKey(store: PostgresStore, { apiKey, id }: ById) {
  if (!await accountsOps.revokeApiKey(store, { ...await keyAdmin(store, apiKey), keyId: String(id) })) throw httpError('API key not found', 404);
  return { revoked: true };
}

export async function listDeliveries(store: PostgresStore, { apiKey, limit = 50, before, beforeId, status }: DeliveryPaging = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const { rows } = await store.pool.query(`SELECT * FROM (SELECT message_id::text||':'||recipient AS id,message_id AS "messageId",recipient,status,response_code AS "responseCode",
    date_trunc('milliseconds',updated_at) AS "updatedAt" FROM postry_delivery_recipients WHERE tenant_id=$1 AND project_id=$2 AND ($6::text IS NULL OR status=$6)) delivery
    WHERE $4::timestamptz IS NULL OR "updatedAt"<$4 OR ("updatedAt"=$4 AND id COLLATE "C"<$5) ORDER BY "updatedAt" DESC, id COLLATE "C" DESC LIMIT $3`,
  [owner.tenantId, owner.projectId, limit, time, id, status ?? null]);
  return rows;
}

export async function metrics(store: PostgresStore, { apiKey }: Keyed = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  const count = async (table: string, column = 'status') => Object.fromEntries((await store.pool.query(`SELECT ${column} AS status,count(*) AS count FROM ${table}
    WHERE tenant_id=$1 AND project_id=$2 GROUP BY 1`, [owner.tenantId, owner.projectId])).rows.map((row) => [row.status, Number(row.count)]));
  return { queue: await store.queue.stats(owner), deliveries: await count('postry_delivery_recipients'), webhooks: await count('postry_events', 'webhook_status'),
    webhookDeliveries: Object.fromEntries((await store.pool.query(`SELECT d.status,count(*) AS count FROM postry_webhook_deliveries d JOIN postry_webhooks w ON w.id=d.webhook_id
      WHERE w.tenant_id=$1 AND w.project_id=$2 GROUP BY 1`, [owner.tenantId, owner.projectId])).rows.map((row) => [row.status, Number(row.count)])) };
}

export async function ready(store: PostgresStore) {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<never>((_resolve, reject) => { timer = setTimeout(() => reject(new Error('database did not answer in time')), 2000); });
  try { await Promise.race([store.pool.query('SELECT 1'), late]); } finally { clearTimeout(timer); }
  return { ready: true };
}
