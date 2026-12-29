// PostgreSQL: the single write of a received message, and what the project already stores.
import { randomUUID } from 'node:crypto';
import type { PoolClient, Queryable } from 'pg';
import { httpError } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { InboundInput } from './context.js';
import { timestamp } from './context.js';
import { rulesFor } from './routing.js';
import { queueForwards } from './forwarding.js';
import { settle } from '../mailbox-rules.js';
import type { PostgresStore } from '../postgres-store.js';

export async function insertInbound(store: PostgresStore, client: PoolClient, { tenantId, projectId, mailboxId, envelopeFrom = null, subject = '', text = '', html = '', rawMime, status = 'accepted', authResults = {}, messageId = null, inReplyTo = null, references = [], recipient, sender = null, scan = 'not_scanned' }: InboundInput) {
  if (!['not_scanned', 'clean', 'spam', 'infected'].includes(scan)) throw httpError('scan is invalid');
  const settled = settle(await rulesFor(client, { tenantId, projectId }, mailboxId), { from: sender ?? envelopeFrom, subject, status, scan });
  const id = randomUUID();
  const eventId = randomUUID();
  const inserted = await client.query(`INSERT INTO postry_inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,
    raw_mime,status,auth_results,message_id_header,in_reply_to,references_json,from_address,scan_status,folder,labels,seen_at)
    SELECT $1,$2,$3,id,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13::jsonb,$15,$16,$17,$18::jsonb,CASE WHEN $19::boolean THEN clock_timestamp() END FROM postry_mailboxes
    WHERE id=$14 AND tenant_id=$2 AND project_id=$3 RETURNING id`,
  [id, tenantId, projectId, envelopeFrom, subject,
    store.vault.seal(text, encryptionContext('inbound_messages', id, 'text_body', tenantId, projectId)),
    store.vault.seal(html, encryptionContext('inbound_messages', id, 'html_body', tenantId, projectId)),
    store.vault.sealBytes(rawMime, encryptionContext('inbound_messages', id, 'raw_mime', tenantId, projectId)), settled.status, JSON.stringify(authResults), messageId, inReplyTo,
    JSON.stringify(references), mailboxId, sender ?? envelopeFrom, scan, settled.folder, JSON.stringify(settled.labels), settled.seen]);
  if (!inserted.rowCount) throw httpError('mailbox not found', 404);
  const payload = { id: eventId, type: 'inbound.received', createdAt: timestamp(), data: { mailboxId, status: settled.status, ...(recipient ? { recipient, authResults } : {}) } };
  await client.query('INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload) VALUES($1,$2,$3,$4,$5::jsonb)',
    [eventId, tenantId, projectId, 'inbound.received', JSON.stringify(payload)]);
  await queueForwards(client, { tenantId, projectId, restrictions: {} }, mailboxId, id, envelopeFrom, settled.status);
  return { id, mailboxId, status: settled.status };
}

export async function storedBytes(store: PostgresStore, client: Queryable, tenantId: string, projectId: string): Promise<number> {
  const { rows: [{ used }] } = await client.query(`SELECT coalesce(sum(octet_length(raw_mime)),0)::bigint AS used FROM postry_inbound_messages
    WHERE tenant_id=$1 AND project_id=$2`, [tenantId, projectId]);
  return Number(used);
}
