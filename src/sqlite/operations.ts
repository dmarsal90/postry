// SQLite: what an operator asks for over the API: keys, deliveries, metrics and readiness.
import { normalizeRestrictions } from '../access.js';
import { httpError, validateLimit } from '../rules.js';
import type { CreateKeyInput, DeliveryPaging, Keyed, ById, Paging } from '../../types/common.js';
import { assertOpen, now, page, requireOwner } from './context.js';
import * as accountsOps from './accounts.js';
import type { Postry } from '../index.js';

// For what outlives the request, new keys and webhooks: the key must not be narrower than what it creates, nor expire before it.
export function keyAdmin(store: Postry, apiKey: string | undefined) {
  const owner = requireOwner(store, apiKey, 'manage');
  requireOwner(store, apiKey, 'read');
  requireOwner(store, apiKey, 'send');
  const expires = store.db.prepare('SELECT expires_at FROM api_keys WHERE id=?').get(owner.id)?.expires_at;
  if (expires || owner.restrictions_json !== '{}') throw httpError('this needs an unrestricted key without expiry', 403);
  return { tenantId: owner.tenant_id as string, projectId: owner.project_id as string };
}

export function listKeys(store: Postry, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  assertOpen(store);
  const cursor = page(before, beforeId, 'created_at');
  const owner = requireOwner(store, apiKey, 'manage');
  validateLimit(limit);
  return store.db.prepare(`SELECT id,name,scopes,restrictions_json,created_at AS createdAt,expires_at AS expiresAt,revoked_at AS revokedAt FROM api_keys
    WHERE tenant_id=? AND project_id=? ${cursor.sql} ${cursor.order} LIMIT ?`).all(owner.tenant_id, owner.project_id, ...cursor.args, limit)
    .map(({ scopes, restrictions_json: restrictions, ...row }) => ({ ...row, scopes: scopes.split(','), ...normalizeRestrictions(JSON.parse(restrictions)) }));
}

export function issueKey(store: Postry, { apiKey, name, scopes, expiresAt, allowedSenders, allowedIps }: CreateKeyInput) {
  return accountsOps.createApiKey(store, { ...keyAdmin(store, apiKey), name, scopes, expiresAt, allowedSenders, allowedIps });
}

export function rotateKey(store: Postry, { apiKey, id }: ById) {
  return accountsOps.rotateApiKey(store, { ...keyAdmin(store, apiKey), keyId: String(id) });
}

export function revokeKey(store: Postry, { apiKey, id }: ById) {
  if (!accountsOps.revokeApiKey(store, { ...keyAdmin(store, apiKey), keyId: String(id) })) throw httpError('API key not found', 404);
  return { revoked: true };
}

export function listDeliveries(store: Postry, { apiKey, limit = 50, before, beforeId, status }: DeliveryPaging = {}) {
  assertOpen(store);
  const cursor = page(before, beforeId, 'updatedAt');
  const owner = requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  return store.db.prepare(`SELECT * FROM (SELECT message_id||':'||recipient AS id,message_id AS messageId,recipient,status,response_code AS responseCode,updated_at AS updatedAt
    FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND (? IS NULL OR status=?)) WHERE 1 ${cursor.sql} ${cursor.order} LIMIT ?`)
    .all(owner.tenant_id, owner.project_id, status ?? null, status ?? null, ...cursor.args, limit);
}

export function metrics(store: Postry, { apiKey }: Keyed = {}) {
  assertOpen(store);
  const owner = requireOwner(store, apiKey, 'read');
  const count = (table: string) => Object.fromEntries(store.db.prepare(`SELECT status,count(*) AS count FROM ${table} WHERE tenant_id=? AND project_id=? GROUP BY status`)
    .all(owner.tenant_id, owner.project_id).map((row) => [row.status, row.count]));
  return { queue: count('jobs'), deliveries: count('delivery_recipients'), webhooks: count('delivery_events'), webhookDeliveries: Object.fromEntries(store.db.prepare(`SELECT d.status,count(*) AS count FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id
    WHERE w.tenant_id=? AND w.project_id=? GROUP BY d.status`).all(owner.tenant_id, owner.project_id).map((row) => [row.status, row.count])) };
}

export function ready(store: Postry) {
  assertOpen(store);
  store.db.prepare('SELECT 1 FROM schema_migrations WHERE applied_at<=? LIMIT 1').get(now());
  return { ready: true };
}
