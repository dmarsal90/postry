// SQLite: addresses this project must not send to.
import { httpError, validateAddress, validateLimit, validateSuppressionReason } from '../rules.js';
import { now, assertOpen, requireOwner } from './context.js';
export function suppress(store, { tenantId, projectId }, address, reason) {
    store.db.prepare('INSERT OR IGNORE INTO suppressions(tenant_id,project_id,address,reason,created_at) VALUES(?,?,?,?,?)')
        .run(tenantId, projectId, address.toLowerCase(), reason, now());
}
export function suppressedAmong(store, { tenantId, projectId }, addresses) {
    const known = store.db.prepare('SELECT 1 FROM suppressions WHERE tenant_id=? AND project_id=? AND address=?');
    return addresses.filter((address) => known.get(tenantId, projectId, address.toLowerCase()));
}
export function addSuppression(store, { apiKey, address, reason }) {
    assertOpen(store);
    const owner = requireOwner(store, apiKey, 'manage');
    const entry = { address: validateAddress(address, 'address').toLowerCase(), reason: validateSuppressionReason(reason) };
    suppress(store, { tenantId: owner.tenant_id, projectId: owner.project_id }, entry.address, entry.reason);
    return entry;
}
export function listSuppressions(store, { apiKey, limit = 50, after = '' } = {}) {
    assertOpen(store);
    const owner = requireOwner(store, apiKey, 'read');
    validateLimit(limit);
    return store.db.prepare('SELECT address,reason,created_at AS createdAt FROM suppressions WHERE tenant_id=? AND project_id=? AND address>? ORDER BY address LIMIT ?')
        .all(owner.tenant_id, owner.project_id, String(after), limit);
}
export function removeSuppression(store, { apiKey, address } = {}) {
    assertOpen(store);
    const owner = requireOwner(store, apiKey, 'manage');
    const removed = store.db.prepare('DELETE FROM suppressions WHERE tenant_id=? AND project_id=? AND address=?')
        .run(owner.tenant_id, owner.project_id, String(address).toLowerCase());
    if (!removed.changes)
        throw httpError('suppression not found', 404);
    return { deleted: true };
}
