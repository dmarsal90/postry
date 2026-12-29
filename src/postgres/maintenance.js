// PostgreSQL: schema, retention, key rotation and backup.
import { normalizeInstant } from '../access.js';
import { applyPostgresSchema, markPostgresLookalikes } from '../postgres-schema.js';
import { httpError } from '../rules.js';
import { SEALED_COLUMNS, encryptionContext } from '../vault.js';
import { requireOwner, transaction } from './context.js';
import { reencryptAttachments } from './attachments.js';
// Raised whenever migrate() changes the schema.
const SCHEMA_VERSION = 15;
export async function migrate(store) {
    const lock = await store.pool.connect();
    try {
        await lock.query("SELECT pg_advisory_lock(hashtext('postry_migrate'))");
        await lock.query('CREATE TABLE IF NOT EXISTS postry_schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())');
        const { rows: [current] } = await lock.query('SELECT coalesce(max(version),0) AS version FROM postry_schema_migrations');
        if (current.version > SCHEMA_VERSION)
            throw new Error('database schema is newer than this version of Postry');
        await applyPostgresSchema(store.pool);
        if (current.version < 8)
            await markPostgresLookalikes(store.pool);
        await lock.query('INSERT INTO postry_schema_migrations(version) VALUES($1) ON CONFLICT DO NOTHING', [SCHEMA_VERSION]);
        return true;
    }
    finally {
        await lock.query("SELECT pg_advisory_unlock(hashtext('postry_migrate'))").catch(() => { });
        lock.release();
    }
}
// Retention: removes finished outbound mail, inbound mail and events older than the cutoff.
export async function purge(store, { apiKey, before } = {}) {
    const owner = await requireOwner(store, apiKey, 'manage');
    const cutoff = normalizeInstant(before, 'before');
    if (!cutoff)
        throw httpError('before is required');
    const scope = [owner.tenantId, owner.projectId, cutoff];
    const finished = `SELECT id FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3
    AND status IN ('captured_local','accepted_by_smtp','partial_bounce','bounced','delivered_to_remote','failed','cancelled')`;
    const { rows: files } = await store.pool.query(`SELECT id AS key,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_attachments WHERE message_id IN (${finished})`, scope);
    const result = await transaction(store, async (client) => {
        await client.query(`DELETE FROM postry_jobs WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId' IN (SELECT id::text FROM (${finished}) done)`, scope);
        const events = await client.query('DELETE FROM postry_events WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3', scope);
        const messages = await client.query(`DELETE FROM postry_messages WHERE id IN (${finished})`, scope);
        const inbound = await client.query('DELETE FROM postry_inbound_messages WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3', scope);
        return { messages: messages.rowCount, inbound: inbound.rowCount, events: events.rowCount };
    });
    // shortcut: a crash here leaves unreferenced objects; add a sweep if that ever matters.
    for (const file of files)
        await store.blobs?.delete(file);
    return result;
}
// Rewrites stored bodies under the active key; run after rotating it and before dropping the old one.
export async function reencrypt(store) {
    let rows = 0;
    for (const [name, columns] of SEALED_COLUMNS) {
        const table = `postry_${name}`;
        for (const { id } of (await store.pool.query(`SELECT id FROM ${table}`)).rows) {
            await transaction(store, async (client) => {
                const { rows: [row] } = await client.query(`SELECT tenant_id,project_id,${columns.join(',')} FROM ${table} WHERE id=$1 FOR UPDATE`, [id]);
                const stale = row ? columns.filter((column) => store.vault.stale(row[column])) : [];
                if (!stale.length)
                    return;
                const context = (column) => encryptionContext(name, id, column, row.tenant_id, row.project_id);
                const values = stale.map((column) => (column === 'raw_mime'
                    ? store.vault.sealBytes(store.vault.openBytes(row[column], context(column)), context(column))
                    : store.vault.seal(store.vault.open(row[column], context(column)), context(column))));
                await client.query(`UPDATE ${table} SET ${stale.map((column, index) => `${column}=$${index + 2}`).join(',')} WHERE id=$1`, [id, ...values]);
                rows += 1;
            });
        }
    }
    return { rows: rows + await reencryptAttachments(store) };
}
