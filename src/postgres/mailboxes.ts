// PostgreSQL: mailboxes, aliases and received mail.
import { randomUUID } from 'node:crypto';
import { groupThreads, httpError, pageCursor, validateAddress, validateLimit } from '../rules.js';
import type { ById, Keyed, MailboxPaging, Paging } from '../../types/common.js';
import { openBodies, requireOwner, transaction, assertRoom, requireVerifiedDomain } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export async function deleteMailbox(store: PostgresStore, { apiKey, id }: Partial<ById> = {}) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const scope = [owner.tenantId, owner.projectId, String(id)];
  return transaction(store, async (client) => {
    const found = await client.query('SELECT address FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE', scope);
    if (!found.rowCount) throw httpError('mailbox not found', 404);
    await client.query(`DELETE FROM postry_mailbox_addresses WHERE address IN (
      SELECT lower(address) FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3
      UNION SELECT lower(address) FROM postry_mailbox_aliases WHERE tenant_id=$1 AND project_id=$2 AND mailbox_id=$3)`, scope);
    await client.query('DELETE FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3', scope);
    return { id: String(id), deleted: true };
  });
}

export async function deleteAlias(store: PostgresStore, { apiKey, id }: Partial<ById> = {}) {
  const owner = await requireOwner(store, apiKey, 'manage');
  return transaction(store, async (client) => {
    const removed = await client.query('DELETE FROM postry_mailbox_aliases WHERE tenant_id=$1 AND project_id=$2 AND id=$3 RETURNING address',
      [owner.tenantId, owner.projectId, String(id)]);
    if (!removed.rowCount) throw httpError('alias not found', 404);
    await client.query('DELETE FROM postry_mailbox_addresses WHERE address=$1', [removed.rows[0].address.toLowerCase()]);
    return { id: String(id), deleted: true };
  });
}

export async function createMailbox(store: PostgresStore, { apiKey, address: mailboxAddress, tenantId, projectId }: Keyed & { address: string; tenantId?: string; projectId?: string }) {
  const owner = await requireOwner(store, apiKey, 'manage');
  if ((tenantId && owner.tenantId !== tenantId) || (projectId && owner.projectId !== projectId)) throw httpError('unauthorized', 401);
  const mailbox = { id: randomUUID(), tenantId: owner.tenantId, projectId: owner.projectId, address: validateAddress(mailboxAddress, 'address').toLowerCase() };
  const client = await store.pool.connect();
  try {
    await client.query('BEGIN');
    await requireVerifiedDomain(store, owner, mailbox.address, 'mailbox', client);
    await assertRoom(store, client, 'postry_mailboxes', 'mailboxes', owner);
    await client.query('INSERT INTO postry_mailbox_addresses(address) VALUES($1)', [mailbox.address]);
    const result = await client.query(`INSERT INTO postry_mailboxes(id,tenant_id,project_id,address)
      VALUES($1,$2,$3,$4) RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",address`,
    [mailbox.id, mailbox.tenantId, mailbox.projectId, mailbox.address]);
    await client.query('COMMIT');
    return result.rows[0];
  } catch (error: any) {
    await client.query('ROLLBACK');
    if (error.code === '23505') throw httpError('mailbox address is already registered', 409);
    throw error;
  } finally { client.release(); }
}

export async function listMailboxes(store: PostgresStore, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const result = await store.pool.query(`SELECT id,tenant_id AS "tenantId",project_id AS "projectId",address,created_at AS "createdAt"
    FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`,
  [owner.tenantId, owner.projectId, limit, time, id]);
  return result.rows;
}

export async function createAlias(store: PostgresStore, { apiKey, mailboxId, address: aliasAddress }: Keyed & { mailboxId: string; address: string }) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const normalizedAddress = validateAddress(aliasAddress, 'address').toLowerCase();
  const client = await store.pool.connect();
  try {
    await client.query('BEGIN');
    await requireVerifiedDomain(store, owner, normalizedAddress, 'alias', client);
    await assertRoom(store, client, 'postry_mailbox_aliases', 'aliases', owner);
    await client.query('INSERT INTO postry_mailbox_addresses(address) VALUES($1)', [normalizedAddress]);
    const result = await client.query(`INSERT INTO postry_mailbox_aliases(id,tenant_id,project_id,mailbox_id,address)
      SELECT $1,$2,$3,id,$4 FROM postry_mailboxes WHERE id=$5 AND tenant_id=$2 AND project_id=$3
      RETURNING id,tenant_id AS "tenantId",project_id AS "projectId",mailbox_id AS "mailboxId",address`,
    [randomUUID(), owner.tenantId, owner.projectId, normalizedAddress, mailboxId]);
    if (!result.rowCount) throw httpError('mailbox not found', 404);
    await client.query('COMMIT');
    return result.rows[0];
  } catch (error: any) {
    await client.query('ROLLBACK');
    if (error.code === '23505') throw httpError('address is already registered', 409);
    throw error;
  } finally { client.release(); }
}

export async function listMailboxMessages(store: PostgresStore, { apiKey, mailboxId, limit = 50, before, beforeId }: Partial<MailboxPaging> = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const mailbox = await store.pool.query('SELECT 1 FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3',
    [mailboxId, owner.tenantId, owner.projectId]);
  if (!mailbox.rowCount) throw httpError('mailbox not found', 404);
  const result = await store.pool.query(`SELECT id,envelope_from AS "from",subject,text_body AS text,html_body AS html,status,auth_results AS "authResults",
    message_id_header AS "messageId",in_reply_to AS "inReplyTo",references_json AS "references",created_at AS "createdAt"
    FROM postry_inbound_messages WHERE mailbox_id=$1 AND tenant_id=$2 AND project_id=$3 AND ($5::timestamptz IS NULL OR created_at<$5 OR (created_at=$5 AND id::text COLLATE "C"<$6)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $4`,
  [mailboxId, owner.tenantId, owner.projectId, limit, time, id]);
  return result.rows.map((row) => openBodies(store, row, 'inbound_messages', row.id, owner.tenantId, owner.projectId));
}

export async function listThreads(store: PostgresStore, { apiKey, mailboxId, limit = 50 }: Partial<Keyed & { mailboxId: string; limit?: number }> = {}) {
  validateLimit(limit);
  return groupThreads(await store.listMailboxMessages({ apiKey, mailboxId, limit: 100 }), limit);
}
