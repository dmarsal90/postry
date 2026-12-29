// PostgreSQL: tenants, projects and API keys.
import { randomBytes, randomUUID } from 'node:crypto';
import { normalizeScopes, normalizeInstant, normalizeRestrictions } from '../access.js';
import { httpError } from '../rules.js';
import type { ApiKeyOwner, CreateApiKeyInput, Scope } from '../../types/common.js';
import { keyDigest } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export async function createTenant(store: PostgresStore, { id = randomUUID(), name }: { id?: string; name: string }) {
  if (typeof name !== 'string' || !name.trim() || name.length > 200) throw httpError('name is required and must be at most 200 characters');
  const result = await store.pool.query('INSERT INTO postry_tenants(id,name) VALUES($1,$2) RETURNING id,name,created_at AS "createdAt"', [id, name.trim()]);
  return result.rows[0];
}

export async function createProject(store: PostgresStore, { tenantId, id = randomUUID(), name }: { tenantId: string; id?: string; name: string }) {
  if (typeof tenantId !== 'string' || !tenantId) throw httpError('tenantId is required');
  if (typeof name !== 'string' || !name.trim() || name.length > 200) throw httpError('name is required and must be at most 200 characters');
  if (!(await store.pool.query('SELECT 1 FROM postry_tenants WHERE id=$1', [tenantId])).rowCount) {
    if (tenantId !== 'local') throw httpError('tenant not found', 404);
    await store.pool.query("INSERT INTO postry_tenants(id,name) VALUES('local','Local') ON CONFLICT DO NOTHING");
  }
  const result = await store.pool.query('INSERT INTO postry_projects(id,tenant_id,name) VALUES($1,$2,$3) RETURNING id,tenant_id AS "tenantId",name', [id, tenantId, name.trim()]);
  return result.rows[0];
}

export async function createApiKey(store: PostgresStore, { tenantId, projectId, name, expiresAt = null, scopes, allowedSenders, allowedIps }: CreateApiKeyInput) {
  if (typeof name !== 'string' || !name.trim() || name.length > 100) throw httpError('name is required and must be at most 100 characters');
  const expiry = normalizeInstant(expiresAt, 'expiresAt');
  const granted = normalizeScopes(scopes);
  const restrictions = normalizeRestrictions({ allowedSenders, allowedIps });
  if (!(await store.pool.query('SELECT 1 FROM postry_projects WHERE tenant_id=$1 AND id=$2', [tenantId, projectId])).rowCount) throw httpError('project not found', 404);
  const secret = `ptry_${randomBytes(32).toString('base64url')}`;
  const result = await store.pool.query(`INSERT INTO postry_api_keys(id,tenant_id,project_id,name,digest,expires_at,scopes,restrictions)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",name,created_at AS "createdAt",expires_at AS "expiresAt"`,
  [randomUUID(), tenantId, projectId, name.trim(), keyDigest(secret), expiry, granted, JSON.stringify(restrictions)]);
  return { ...result.rows[0], scopes: granted.split(',') as Scope[], ...restrictions, secret };
}

// Issues a replacement with the same name, scopes and expiry, then revokes the old key.
export async function rotateApiKey(store: PostgresStore, { tenantId, projectId, keyId }: ApiKeyOwner & { keyId: string }) {
  const old = await store.pool.query(`SELECT name,scopes,restrictions,expires_at AS "expiresAt" FROM postry_api_keys
    WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND revoked_at IS NULL`, [keyId, tenantId, projectId]);
  if (!old.rowCount) throw httpError('API key not found', 404);
  const { name, scopes, restrictions, expiresAt } = old.rows[0];
  const next = await store.createApiKey({ tenantId, projectId, name, expiresAt: expiresAt?.toISOString() ?? null, scopes: scopes.split(',') as Scope[], ...restrictions });
  await store.revokeApiKey({ tenantId, projectId, keyId });
  return next;
}

export async function revokeApiKey(store: PostgresStore, { tenantId, projectId, keyId }: ApiKeyOwner & { keyId: string }) {
  const result = await store.pool.query(`UPDATE postry_api_keys SET revoked_at=clock_timestamp()
    WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND revoked_at IS NULL`, [keyId, tenantId, projectId]);
  return result.rowCount === 1;
}
