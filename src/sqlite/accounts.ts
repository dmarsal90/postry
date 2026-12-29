// SQLite: tenants, projects and API keys.
import { randomBytes, randomUUID } from 'node:crypto';
import { normalizeScopes, normalizeInstant, normalizeRestrictions } from '../access.js';
import { httpError } from '../rules.js';
import type { ApiKeyOwner, CreateApiKeyInput, Scope } from '../../types/common.js';
import { now, digest, badRequest, assertOpen } from './context.js';
import type { Postry } from '../index.js';

export function createTenant(store: Postry, { id = randomUUID(), name }: { id?: string; name: string }) {
  assertOpen(store);
  if (typeof name !== 'string' || !name.trim() || name.length > 200) throw badRequest('name is required and must be at most 200 characters');
  store.db.prepare('INSERT INTO tenants(id,name,created_at) VALUES(?,?,?)').run(id, name.trim(), now());
  return { id, name: name.trim() };
}

export function createProject(store: Postry, { tenantId, id = randomUUID(), name }: { tenantId: string; id?: string; name: string }) {
  assertOpen(store);
  if (!store.db.prepare('SELECT 1 FROM tenants WHERE id=?').get(tenantId)) {
    if (tenantId !== 'local') throw Object.assign(new Error('tenant not found'), { statusCode: 404 });
    store.createTenant({ id: 'local', name: 'Local' });
  }
  if (typeof name !== 'string' || !name.trim() || name.length > 200) throw badRequest('name is required and must be at most 200 characters');
  store.db.prepare('INSERT INTO projects(id,tenant_id,name,created_at) VALUES(?,?,?,?)').run(id, tenantId, name.trim(), now());
  return { id, tenantId, name: name.trim() };
}

export function createApiKey(store: Postry, { tenantId, projectId, name, expiresAt = null, scopes, allowedSenders, allowedIps }: CreateApiKeyInput) {
  assertOpen(store);
  if (typeof name !== 'string' || !name.trim() || name.length > 100) throw badRequest('name is required and must be at most 100 characters');
  const expiry = normalizeInstant(expiresAt, 'expiresAt');
  const granted = normalizeScopes(scopes);
  const restrictions = normalizeRestrictions({ allowedSenders, allowedIps });
  if (!store.db.prepare('SELECT 1 FROM projects WHERE tenant_id=? AND id=?').get(tenantId, projectId)) throw httpError('project not found', 404);
  const secret = `ptry_${randomBytes(32).toString('base64url')}`;
  const id = randomUUID();
  store.db.prepare('INSERT INTO api_keys(id,tenant_id,project_id,name,digest,created_at,expires_at,scopes,restrictions_json) VALUES(?,?,?,?,?,?,?,?,?)')
    .run(id, tenantId, projectId, name.trim(), digest(secret), now(), expiry, granted, JSON.stringify(restrictions));
  return { id, tenantId, projectId, name: name.trim(), expiresAt: expiry, scopes: granted.split(',') as Scope[], ...restrictions, secret };
}

// Issues a replacement with the same name, scopes and expiry, then revokes the old key.
export function rotateApiKey(store: Postry, { tenantId, projectId, keyId }: ApiKeyOwner & { keyId: string }) {
  assertOpen(store);
  const old = store.db.prepare('SELECT name,scopes,expires_at,restrictions_json FROM api_keys WHERE id=? AND tenant_id=? AND project_id=? AND revoked_at IS NULL')
    .get(keyId, tenantId, projectId);
  if (!old) throw Object.assign(new Error('API key not found'), { statusCode: 404 });
  const next = store.createApiKey({ tenantId, projectId, name: old.name, expiresAt: old.expires_at, scopes: old.scopes.split(','), ...JSON.parse(old.restrictions_json) });
  store.revokeApiKey({ tenantId, projectId, keyId });
  return next;
}

export function revokeApiKey(store: Postry, { tenantId, projectId, keyId }: ApiKeyOwner & { keyId: string }) {
  assertOpen(store);
  const result = store.db.prepare('UPDATE api_keys SET revoked_at=? WHERE id=? AND tenant_id=? AND project_id=? AND revoked_at IS NULL')
    .run(now(), keyId, tenantId, projectId);
  return result.changes === 1;
}
