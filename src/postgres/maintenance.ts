// PostgreSQL: schema, retention, key rotation and export.
import { normalizeInstant } from '../access.js';
import { applyPostgresSchema, markPostgresLookalikes } from '../postgres-schema.js';
import { httpError, withEnvelope } from '../rules.js';
import { withholdCode } from '../forwarding-rules.js';
import { exportedAttachments, writeExport, type ExportRecord } from '../export-file.js';
import { SEALED_COLUMNS, encryptionContext } from '../vault.js';
import type { Keyed } from '../../types/common.js';
import { openBodies, requireOwner, transaction } from './context.js';
import { loadAttachments, reencryptAttachments } from './attachments.js';
import type { PoolClient } from 'pg';
import type { PostgresStore } from '../postgres-store.js';

// Raised whenever migrate() changes the schema.
const SCHEMA_VERSION = 18;

export async function migrate(store: PostgresStore) {
  const lock = await store.pool.connect();
  try {
    await lock.query("SELECT pg_advisory_lock(hashtext('postry_migrate'))");
    await lock.query('CREATE TABLE IF NOT EXISTS postry_schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp())');
    const { rows: [current] } = await lock.query('SELECT coalesce(max(version),0) AS version FROM postry_schema_migrations');
    if (current.version > SCHEMA_VERSION) throw new Error('database schema is newer than this version of Postry');
    await applyPostgresSchema(store.pool);
    if (current.version < 8) await markPostgresLookalikes(store.pool);
    await lock.query('INSERT INTO postry_schema_migrations(version) VALUES($1) ON CONFLICT DO NOTHING', [SCHEMA_VERSION]);
    return true;
  } finally {
    await lock.query("SELECT pg_advisory_unlock(hashtext('postry_migrate'))").catch(() => {});
    lock.release();
  }
}

// Retention: removes finished outbound mail, inbound mail and events older than the cutoff.
export async function purge(store: PostgresStore, { apiKey, before }: Partial<Keyed & { before: string }> = {}) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const cutoff = normalizeInstant(before, 'before');
  if (!cutoff) throw httpError('before is required');
  const scope = [owner.tenantId, owner.projectId, cutoff];
  const finished = `SELECT id FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3
    AND status IN ('captured_local','accepted_by_smtp','partial_bounce','bounced','delivered_to_remote','failed','cancelled')`;
  const { rows: files } = await store.pool.query(`SELECT id AS key,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_attachments WHERE message_id IN (${finished})`, scope);
  // Without the store the rows would go and the objects would stay, with nothing left that names them.
  if (files.length && !store.blobs) throw httpError('attachments need an attachmentStore to be configured');
  const result = await transaction(store, async (client) => {
    await client.query(`DELETE FROM postry_jobs WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId' IN (SELECT id::text FROM (${finished}) done)`, scope);
    const events = await client.query('DELETE FROM postry_events WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3', scope);
    const messages = await client.query(`DELETE FROM postry_messages WHERE id IN (${finished})`, scope);
    const inbound = await client.query('DELETE FROM postry_inbound_messages WHERE tenant_id=$1 AND project_id=$2 AND created_at<$3', scope);
    return { messages: messages.rowCount!, inbound: inbound.rowCount!, events: events.rowCount! };
  });
  // shortcut: a crash here leaves unreferenced objects; add a sweep if that ever matters.
  // One object that cannot be deleted must not leave the ones after it behind.
  let left = 0;
  for (const file of files) {
    try { await store.blobs!.delete(file); } catch { left += 1; }
  }
  if (left) throw httpError(`the records were purged, but ${left} attachment objects could not be deleted`, 502);
  return result;
}

// Rewrites stored bodies under the active key; run after rotating it and before dropping the old one.
export async function reencrypt(store: PostgresStore) {
  let rows = 0;
  for (const [name, columns] of SEALED_COLUMNS) {
    const table = `postry_${name}`;
    for (const { id } of (await store.pool.query(`SELECT id FROM ${table}`)).rows) {
      await transaction(store, async (client) => {
        const { rows: [row] } = await client.query(`SELECT tenant_id,project_id,${columns.join(',')} FROM ${table} WHERE id=$1 FOR UPDATE`, [id]);
        const stale = row ? columns.filter((column: string) => store.vault.stale(row[column])) : [];
        if (!stale.length) return;
        const context = (column: string) => encryptionContext(name, id, column, row.tenant_id, row.project_id);
        const values = stale.map((column: string) => (column === 'raw_mime'
          ? store.vault.sealBytes(store.vault.openBytes(row[column], context(column)), context(column))
          : store.vault.seal(store.vault.open(row[column], context(column)), context(column))));
        await client.query(`UPDATE ${table} SET ${stale.map((column, index) => `${column}=$${index + 2}`).join(',')} WHERE id=$1`, [id, ...values]);
        rows += 1;
      });
    }
  }
  return { rows: rows + await reencryptAttachments(store) };
}

async function* exportRecords(store: PostgresStore, client: PoolClient, tenantId: string, projectId: string): AsyncGenerator<ExportRecord> {
  const scope = [tenantId, projectId];
  const ids = async (table: string) => (await client.query(`SELECT id::text AS id FROM ${table} WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at,id`, scope)).rows.map((row) => String(row.id));
  const one = async (sql: string, id: string) => (await client.query(sql, [id])).rows[0];
  for (const id of await ids('postry_messages')) {
    const { key, ...row } = await one(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,extra_json AS extra,status,
      created_at AS "createdAt",idempotency_key AS key FROM postry_messages WHERE id=$1`, id);
    const open = withholdCode(key, withEnvelope(openBodies(store, row, 'messages', id, tenantId, projectId)));
    yield { type: 'message', ...open, attachments: exportedAttachments(await loadAttachments(store, client, { tenantId, projectId } as never, id)) };
  }
  for (const id of await ids('postry_inbound_messages')) {
    const { raw, ...row } = await one(`SELECT i.id,m.address AS mailbox,i.envelope_from AS "envelopeFrom",i.subject,i.text_body AS text,i.html_body AS html,i.raw_mime AS raw,
      i.status,i.folder,i.labels,i.seen_at AS "seenAt",i.created_at AS "createdAt" FROM postry_inbound_messages i JOIN postry_mailboxes m ON m.id=i.mailbox_id WHERE i.id=$1`, id);
    const mime: Buffer = store.vault.openBytes(raw, encryptionContext('inbound_messages', id, 'raw_mime', tenantId, projectId));
    yield { type: 'inbound', ...openBodies(store, row, 'inbound_messages', id, tenantId, projectId), raw: mime.toString('base64') };
  }
  for (const id of await ids('postry_events')) {
    const row = await one('SELECT id,event_type AS type,payload,created_at AS "createdAt" FROM postry_events WHERE id=$1', id);
    yield { ...row.payload, type: 'event', id: row.id, eventType: row.type, createdAt: row.createdAt };
  }
}

// Everything a project sent, received and logged. Keys and other secrets are not part of it.
export async function exportProject(store: PostgresStore, { tenantId, projectId, destination }: { tenantId?: string; projectId?: string; destination?: string } = {}) {
  const client = await store.pool.connect();
  try {
    // One read snapshot: a purge running meanwhile cannot take away half of a message.
    await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    if (!(await client.query('SELECT 1 FROM postry_projects WHERE tenant_id=$1 AND id=$2', [String(tenantId), String(projectId)])).rowCount) throw httpError('project not found', 404);
    return await writeExport(destination, async (emit) => {
      for await (const record of exportRecords(store, client, String(tenantId), String(projectId))) emit(record);
    });
  } finally {
    await client.query('ROLLBACK').catch(() => {});
    client.release();
  }
}
