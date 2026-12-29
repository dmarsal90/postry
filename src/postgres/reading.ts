// PostgreSQL: reading and organizing received mail.
import { granted } from '../access.js';
import { httpError, pageCursor, validateLimit } from '../rules.js';
import { composeForward, composeReply, validateChanges, validateFilters, type Filters, type Source } from '../mailbox-rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, ForwardInput, InboundChanges, InboundFilters, Keyed, MailboxPaging, ReplyInput, Scope } from '../../types/common.js';
import { openBodies, requireOwner, type Owner } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

const COLUMNS = `id::text AS id,mailbox_id AS "mailboxId",envelope_from AS "from",from_address AS "headerFrom",subject,text_body AS text,html_body AS html,status,scan_status AS scan,
  message_id_header AS "messageId",in_reply_to AS "inReplyTo",references_json AS "references",auth_results AS "authResults",seen_at AS "seenAt",folder,labels,created_at AS "createdAt"`;

function view(store: PostgresStore, owner: Owner, row: any) {
  const { seenAt, mailbox_id: _box, ...rest } = openBodies(store, row, 'inbound_messages', row.id, owner.tenantId, owner.projectId);
  return { ...rest, read: seenAt !== null };
}

async function requireMailbox(store: PostgresStore, owner: Owner, mailboxId: unknown): Promise<void> {
  const found = await store.pool.query('SELECT 1 FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3', [mailboxId, owner.tenantId, owner.projectId]);
  if (!found.rowCount || !granted(owner.member, mailboxId)) throw httpError('mailbox not found', 404);
}

const CONDITIONS: Record<keyof Filters, (at: string) => string> = {
  folder: (at) => `folder=${at}`, label: (at) => `labels ? ${at}`, unread: (at) => `(seen_at IS NULL)=${at}::boolean`,
  from: (at) => `strpos(lower(coalesce(from_address,envelope_from)),${at})>0`, subject: (at) => `strpos(lower(subject),${at})>0`,
  since: (at) => `created_at>=${at}`, until: (at) => `created_at<${at}`,
};

export async function listMailboxMessages(store: PostgresStore, { apiKey, mailboxId, limit = 50, before, beforeId, ...wanted }: Partial<MailboxPaging & InboundFilters> = {}) {
  const owner = await requireOwner(store, apiKey, 'read', true);
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  await requireMailbox(store, owner, mailboxId);
  const filters = Object.entries(validateFilters(wanted)) as Array<[keyof Filters, unknown]>;
  const where = filters.map(([name], index) => `AND ${CONDITIONS[name](`$${index + 7}`)}`).join(' ');
  const { rows } = await store.pool.query(`SELECT ${COLUMNS} FROM postry_inbound_messages WHERE mailbox_id=$1 AND tenant_id=$2 AND project_id=$3
    AND ($5::timestamptz IS NULL OR created_at<$5 OR (created_at=$5 AND id::text COLLATE "C"<$6)) ${where} ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $4`,
  [mailboxId, owner.tenantId, owner.projectId, limit, time, id, ...filters.map(([, value]) => value)]);
  return rows.map((row) => view(store, owner, row));
}

async function find(store: PostgresStore, apiKey: string | undefined, id: unknown, scope: Scope, columns: string) {
  const owner = await requireOwner(store, apiKey, scope, true);
  const { rows: [row] } = await store.pool.query(`SELECT mailbox_id AS box,${columns} FROM postry_inbound_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`, [String(id), owner.tenantId, owner.projectId]);
  if (!row || !granted(owner.member, row.box)) throw httpError('message not found', 404);
  const { box, ...found } = row;
  return { owner, row: { ...found, mailbox_id: found.mailbox_id ?? box } };
}

export async function getInboundMessage(store: PostgresStore, { apiKey, id }: ById) {
  const { owner, row } = await find(store, apiKey, id, 'read', COLUMNS);
  return view(store, owner, row);
}

export async function updateInboundMessage(store: PostgresStore, { apiKey, id, ...wanted }: ById & InboundChanges) {
  const { owner } = await find(store, apiKey, id, 'manage', 'id');
  const { read, folder, labels } = validateChanges(wanted);
  // The first reading is the one remembered.
  await store.pool.query(`UPDATE postry_inbound_messages SET
      seen_at=CASE WHEN $4::boolean IS NULL THEN seen_at WHEN $4 THEN coalesce(seen_at,clock_timestamp()) END,
      folder=coalesce($5,folder), labels=coalesce($6::jsonb,labels)
    WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`,
  [String(id), owner.tenantId, owner.projectId, read ?? null, folder ?? null, labels ? JSON.stringify(labels) : null]);
  return getInboundMessage(store, { apiKey, id });
}

export async function listFolders(store: PostgresStore, { apiKey, mailboxId }: Keyed & { mailboxId?: string } = {}) {
  const owner = await requireOwner(store, apiKey, 'read', true);
  await requireMailbox(store, owner, mailboxId);
  const { rows } = await store.pool.query(`SELECT folder,count(*)::integer AS total,count(*) FILTER (WHERE seen_at IS NULL)::integer AS unread FROM postry_inbound_messages
    WHERE mailbox_id=$1 AND tenant_id=$2 AND project_id=$3 GROUP BY folder ORDER BY folder`, [mailboxId, owner.tenantId, owner.projectId]);
  return rows;
}

async function source(store: PostgresStore, { apiKey, id }: ById): Promise<Source> {
  const { owner, row } = await find(store, apiKey, id, 'read', 'status,raw_mime,mailbox_id');
  const { rows: [mailbox] } = await store.pool.query('SELECT address FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3', [row.mailbox_id, owner.tenantId, owner.projectId]);
  return { status: row.status, mailboxAddress: mailbox.address, raw: store.vault.openBytes(row.raw_mime, encryptionContext('inbound_messages', String(id), 'raw_mime', owner.tenantId, owner.projectId)) };
}

export async function replyToMessage(store: PostgresStore, input: ReplyInput) {
  return store.send(await composeReply(await source(store, input), input));
}

export async function forwardMessage(store: PostgresStore, input: ForwardInput) {
  return store.send(await composeForward(await source(store, input), input));
}
