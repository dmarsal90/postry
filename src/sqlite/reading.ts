// SQLite: reading and organizing received mail.
import { granted } from '../access.js';
import { httpError, validateLimit } from '../rules.js';
import { composeForward, composeReply, validateChanges, validateFilters, type Filters, type Source } from '../mailbox-rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, ForwardInput, InboundChanges, InboundFilters, Keyed, MailboxPaging, ReplyInput, Scope } from '../../types/common.js';
import { now, openBodies, page, requireOwner, type KeyRow } from './context.js';
import type { Postry } from '../index.js';

const COLUMNS = `id,mailbox_id AS mailboxId,envelope_from AS "from",from_address AS headerFrom,subject,text_body AS text,html_body AS html,status,scan_status AS scan,message_id_header AS messageId,
  in_reply_to AS inReplyTo,references_json AS referencesJson,auth_results_json AS authResultsJson,seen_at AS seenAt,folder,labels_json AS labelsJson,created_at AS createdAt`;

function view(store: Postry, owner: KeyRow, row: any) {
  const { referencesJson, authResultsJson, labelsJson, seenAt, mailbox_id: _box, ...rest } = openBodies(store, row, 'inbound_messages', row.id, owner.tenant_id, owner.project_id);
  return { ...rest, references: JSON.parse(referencesJson), authResults: JSON.parse(authResultsJson), labels: JSON.parse(labelsJson), read: seenAt !== null };
}

function requireMailbox(store: Postry, owner: KeyRow, mailboxId: unknown): void {
  if (!granted(owner.member, mailboxId) || !store.db.prepare('SELECT 1 FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id)) throw httpError('mailbox not found', 404);
}

const CONDITIONS: Record<keyof Filters, string> = {
  folder: 'folder=?', label: 'EXISTS(SELECT 1 FROM json_each(labels_json) WHERE value=?)', unread: '(seen_at IS NULL)=?',
  from: 'instr(casefold(coalesce(from_address,envelope_from)),?)>0', subject: 'instr(casefold(subject),?)>0', since: 'created_at>=?', until: 'created_at<?',
};

export function listMailboxMessages(store: Postry, { apiKey, mailboxId, limit = 50, before, beforeId, ...wanted }: Partial<MailboxPaging & InboundFilters> = {}) {
  const cursor = page(before, beforeId, 'created_at');
  const owner = requireOwner(store, apiKey, 'read', true);
  validateLimit(limit);
  requireMailbox(store, owner, mailboxId);
  const filters = Object.entries(validateFilters(wanted)) as Array<[keyof Filters, unknown]>;
  const where = filters.map(([name]) => `AND ${CONDITIONS[name]}`).join(' ');
  const values = filters.map(([, value]) => (typeof value === 'boolean' ? Number(value) : value));
  return store.db.prepare(`SELECT ${COLUMNS} FROM inbound_messages WHERE mailbox_id=? AND tenant_id=? AND project_id=? ${where} ${cursor.sql} ${cursor.order} LIMIT ?`)
    .all(mailboxId, owner.tenant_id, owner.project_id, ...values, ...cursor.args, limit).map((row) => view(store, owner, row));
}

function find(store: Postry, apiKey: string | undefined, id: unknown, scope: Scope, columns: string) {
  const owner = requireOwner(store, apiKey, scope, true);
  const row = store.db.prepare(`SELECT mailbox_id AS box,${columns} FROM inbound_messages WHERE id=? AND tenant_id=? AND project_id=?`).get(String(id), owner.tenant_id, owner.project_id);
  if (!row || !granted(owner.member, row.box)) throw httpError('message not found', 404);
  const { box, ...found } = row;
  return { owner, row: { ...found, mailbox_id: found.mailbox_id ?? box } };
}

export function getInboundMessage(store: Postry, { apiKey, id }: ById) {
  const { owner, row } = find(store, apiKey, id, 'read', COLUMNS);
  return view(store, owner, row);
}

export function updateInboundMessage(store: Postry, { apiKey, id, ...wanted }: ById & InboundChanges) {
  const { owner } = find(store, apiKey, id, 'manage', 'id');
  const { read, folder, labels } = validateChanges(wanted);
  const changes: Array<[string, unknown]> = [];
  // The first reading is the one remembered.
  if (read !== undefined) changes.push(read ? ['seen_at=coalesce(seen_at,?)', now()] : ['seen_at=?', null]);
  if (folder !== undefined) changes.push(['folder=?', folder]);
  if (labels !== undefined) changes.push(['labels_json=?', JSON.stringify(labels)]);
  store.db.prepare(`UPDATE inbound_messages SET ${changes.map(([sql]) => sql).join(',')} WHERE id=? AND tenant_id=? AND project_id=?`)
    .run(...changes.map(([, value]) => value), String(id), owner.tenant_id, owner.project_id);
  return getInboundMessage(store, { apiKey, id });
}

export function listFolders(store: Postry, { apiKey, mailboxId }: Keyed & { mailboxId?: string } = {}) {
  const owner = requireOwner(store, apiKey, 'read', true);
  requireMailbox(store, owner, mailboxId);
  return store.db.prepare(`SELECT folder,count(*) AS total,sum(seen_at IS NULL) AS unread FROM inbound_messages
    WHERE mailbox_id=? AND tenant_id=? AND project_id=? GROUP BY folder ORDER BY folder`).all(mailboxId, owner.tenant_id, owner.project_id).map((row) => ({ ...row }));
}

function source(store: Postry, { apiKey, id }: ById): Source {
  const { owner, row } = find(store, apiKey, id, 'read', 'status,raw_mime,mailbox_id');
  const { address } = store.db.prepare('SELECT address FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(row.mailbox_id, owner.tenant_id, owner.project_id);
  return { status: row.status, mailboxAddress: address, raw: store.vault.openBytes(row.raw_mime, encryptionContext('inbound_messages', String(id), 'raw_mime', owner.tenant_id, owner.project_id)) };
}

export async function replyToMessage(store: Postry, input: ReplyInput) {
  return store.send(await composeReply(source(store, input), input));
}

export async function forwardMessage(store: Postry, input: ForwardInput) {
  return store.send(await composeForward(source(store, input), input));
}

