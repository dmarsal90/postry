// PostgreSQL: addresses this project must not send to.
import type { PoolClient } from 'pg';
import { httpError, validateAddress, validateLimit, validateSuppressionReason } from '../rules.js';
import type { Keyed, SuppressionInput, SuppressionPaging } from '../../types/common.js';
import { requireOwner, type Owner } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

type Queryable = Pick<PoolClient, 'query'>;

export async function suppress(client: Queryable, { tenantId, projectId }: Owner, address: string, reason: string): Promise<void> {
  await client.query('INSERT INTO postry_suppressions(tenant_id,project_id,address,reason) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',
    [tenantId, projectId, address.toLowerCase(), reason]);
}

export async function suppressedAmong(client: Queryable, { tenantId, projectId }: Owner, addresses: string[]): Promise<string[]> {
  const { rows } = await client.query('SELECT address FROM postry_suppressions WHERE tenant_id=$1 AND project_id=$2 AND address=ANY($3)',
    [tenantId, projectId, addresses.map((address) => address.toLowerCase())]);
  const found = new Set(rows.map((row: { address: string }) => row.address));
  return addresses.filter((address) => found.has(address.toLowerCase()));
}

export async function addSuppression(store: PostgresStore, { apiKey, address, reason }: SuppressionInput) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const entry = { address: validateAddress(address, 'address').toLowerCase(), reason: validateSuppressionReason(reason) };
  await suppress(store.pool, owner, entry.address, entry.reason);
  return entry;
}

export async function listSuppressions(store: PostgresStore, { apiKey, limit = 50, after = '' }: SuppressionPaging = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { rows } = await store.pool.query(`SELECT address,reason,created_at AS "createdAt" FROM postry_suppressions
    WHERE tenant_id=$1 AND project_id=$2 AND address COLLATE "C">$3 ORDER BY address COLLATE "C" LIMIT $4`, [owner.tenantId, owner.projectId, String(after), limit]);
  return rows;
}

export async function removeSuppression(store: PostgresStore, { apiKey, address }: Partial<Keyed & { address: string }> = {}) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const removed = await store.pool.query('DELETE FROM postry_suppressions WHERE tenant_id=$1 AND project_id=$2 AND address=$3',
    [owner.tenantId, owner.projectId, String(address).toLowerCase()]);
  if (!removed.rowCount) throw httpError('suppression not found', 404);
  return { deleted: true };
}
