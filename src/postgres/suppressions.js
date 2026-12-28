import { httpError, validateAddress, validateLimit, validateSuppressionReason } from '../rules.js';
import { requireOwner } from './context.js';
export async function suppress(client, { tenantId, projectId }, address, reason) {
    await client.query('INSERT INTO postry_suppressions(tenant_id,project_id,address,reason) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING', [tenantId, projectId, address.toLowerCase(), reason]);
}
export async function suppressedAmong(client, { tenantId, projectId }, addresses) {
    const { rows } = await client.query('SELECT address FROM postry_suppressions WHERE tenant_id=$1 AND project_id=$2 AND address=ANY($3)', [tenantId, projectId, addresses.map((address) => address.toLowerCase())]);
    const found = new Set(rows.map((row) => row.address));
    return addresses.filter((address) => found.has(address.toLowerCase()));
}
export async function addSuppression(store, { apiKey, address, reason }) {
    const owner = await requireOwner(store, apiKey, 'manage');
    const entry = { address: validateAddress(address, 'address').toLowerCase(), reason: validateSuppressionReason(reason) };
    await suppress(store.pool, owner, entry.address, entry.reason);
    return entry;
}
export async function listSuppressions(store, { apiKey, limit = 50, after = '' } = {}) {
    const owner = await requireOwner(store, apiKey, 'read');
    validateLimit(limit);
    const { rows } = await store.pool.query(`SELECT address,reason,created_at AS "createdAt" FROM postry_suppressions
    WHERE tenant_id=$1 AND project_id=$2 AND address COLLATE "C">$3 ORDER BY address COLLATE "C" LIMIT $4`, [owner.tenantId, owner.projectId, String(after), limit]);
    return rows;
}
export async function removeSuppression(store, { apiKey, address } = {}) {
    const owner = await requireOwner(store, apiKey, 'manage');
    const removed = await store.pool.query('DELETE FROM postry_suppressions WHERE tenant_id=$1 AND project_id=$2 AND address=$3', [owner.tenantId, owner.projectId, String(address).toLowerCase()]);
    if (!removed.rowCount)
        throw httpError('suppression not found', 404);
    return { deleted: true };
}
