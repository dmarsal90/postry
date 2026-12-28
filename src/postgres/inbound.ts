// PostgreSQL: the SMTP receiver and inbound storage.
import { randomUUID } from 'node:crypto';
import type { PoolClient, Queryable } from 'pg';
import { assertSmtpOptions, startInboundSmtp } from '../inbound-smtp.js';
import { httpError, MAX_MESSAGE_BYTES } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { SmtpListenOptions } from '../../types/common.js';
import type { InboundDelivery } from '../inbound-smtp.js';
import type { InboundInput } from './context.js';
import { timestamp, transaction } from './context.js';
import { applyDsn } from './delivery.js';
import type { PostgresStore } from '../postgres-store.js';

export async function storeInbound(store: PostgresStore, { _client = null, ...input }: InboundInput & { _client?: PoolClient | null }) {
  if (typeof input.tenantId !== 'string' || !input.tenantId || typeof input.projectId !== 'string' || !input.projectId) throw httpError('tenantId and projectId are required');
  if (!Buffer.isBuffer(input.rawMime)) throw httpError('rawMime must be a Buffer');
  return _client ? insertInbound(store, _client, input) : transaction(store, (client) => insertInbound(store, client, input));
}

export async function insertInbound(store: PostgresStore, client: PoolClient, { tenantId, projectId, mailboxId, envelopeFrom = null, subject = '', text = '', html = '', rawMime, status = 'accepted', authResults = {}, messageId = null, inReplyTo = null, references = [], recipient }: InboundInput) {
  const id = randomUUID();
  const eventId = randomUUID();
  const inserted = await client.query(`INSERT INTO postry_inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,
    raw_mime,status,auth_results,message_id_header,in_reply_to,references_json)
    SELECT $1,$2,$3,id,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13::jsonb FROM postry_mailboxes
    WHERE id=$14 AND tenant_id=$2 AND project_id=$3 RETURNING id`,
  [id, tenantId, projectId, envelopeFrom, subject,
    store.vault.seal(text, encryptionContext('inbound_messages', id, 'text_body', tenantId, projectId)),
    store.vault.seal(html, encryptionContext('inbound_messages', id, 'html_body', tenantId, projectId)),
    store.vault.sealBytes(rawMime, encryptionContext('inbound_messages', id, 'raw_mime', tenantId, projectId)), status, JSON.stringify(authResults), messageId, inReplyTo,
    JSON.stringify(references), mailboxId]);
  if (!inserted.rowCount) throw httpError('mailbox not found', 404);
  const payload = { id: eventId, type: 'inbound.received', createdAt: timestamp(), data: { mailboxId, status, ...(recipient ? { recipient, authResults } : {}) } };
  await client.query('INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload) VALUES($1,$2,$3,$4,$5::jsonb)',
    [eventId, tenantId, projectId, 'inbound.received', JSON.stringify(payload)]);
  return { id, mailboxId, status };
}

export async function listenSmtp(store: PostgresStore, { host = '127.0.0.1', port = 0, maxMessageBytes = MAX_MESSAGE_BYTES, maxMessagesPerMinutePerIp = 100, maxConnectionsPerIp = 25, key, cert, requireTls = false, domainAuth = {}, onError }: SmtpListenOptions = {}) {
  if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('PostgresStore SMTP listener is restricted to loopback');
  assertSmtpOptions({ maxMessageBytes, maxMessagesPerMinutePerIp, key, cert });
  return startInboundSmtp({ host, port, key, cert, requireTls, maxMessageBytes, maxMessagesPerMinutePerIp, maxConnectionsPerIp, domainAuth, onError,
    listeners: store.listeners,
    findRecipient: async (address) => (await store.pool.query(`SELECT id FROM postry_mailboxes WHERE lower(address)=$1
      UNION ALL SELECT mailbox_id AS id FROM postry_mailbox_aliases WHERE lower(address)=$1 LIMIT 2`, [address])).rowCount ?? 0,
    countMessage: (ip) => countSmtpMessage(store, ip),
    store: (delivery) => receive(store, delivery),
  });
}

export async function countSmtpMessage(store: PostgresStore, scope: string): Promise<number> {
  const time = Date.now();
  const { rows: [{ count }] } = await store.pool.query(`INSERT INTO postry_smtp_rate_limits AS current(scope,window_start,count) VALUES($1,$2,1)
    ON CONFLICT(scope) DO UPDATE SET
      window_start=CASE WHEN $2-current.window_start<60000 THEN current.window_start ELSE $2 END,
      count=CASE WHEN $2-current.window_start<60000 THEN current.count+1 ELSE 1 END
    RETURNING count`, [scope, time]);
  if (count === 1) await store.pool.query('DELETE FROM postry_smtp_rate_limits WHERE window_start<$1', [time - 60_000]);
  return count;
}

// All recipients of one SMTP transaction are stored together or not at all.
export async function receive(store: PostgresStore, { raw, content, envelopeFrom, recipients, status, authResults, report }: InboundDelivery): Promise<void> {
  await transaction(store, async (client) => {
    const targets = [];
    for (const recipient of recipients) {
      const matches = await client.query(`SELECT id,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_mailboxes WHERE lower(address)=$1
        UNION ALL SELECT m.id,m.tenant_id AS "tenantId",m.project_id AS "projectId" FROM postry_mailbox_aliases a
        JOIN postry_mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=$1 LIMIT 2`, [recipient]);
      if (matches.rowCount !== 1) throw Object.assign(new Error('recipient no longer exists'), { responseCode: 451 });
      targets.push({ ...matches.rows[0], recipient });
    }
    // Lock every affected project, always in the same order, so that concurrent deliveries cannot overshoot a quota or deadlock.
    for (const [tenantId, projectId] of [...new Set(targets.map((t) => JSON.stringify([t.tenantId, t.projectId])))].sort().map((value) => JSON.parse(value))) {
      await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [tenantId, projectId]);
    }
    for (const { id: mailboxId, tenantId, projectId, recipient } of targets) {
      const stored = await storedBytes(store, client, tenantId, projectId);
      if (stored + store.vault.sealBytes(raw, encryptionContext('inbound_messages', mailboxId, 'raw_mime', tenantId, projectId)).length > store.limits.storedBytes) {
        throw Object.assign(new Error('mailbox storage is full'), { responseCode: 452 });
      }
      await store.storeInbound({ ...content, tenantId, projectId, mailboxId, envelopeFrom, rawMime: raw, status, authResults, recipient, _client: client });
      await applyDsn(store, client, report, tenantId, projectId);
    }
  });
}

export async function storedBytes(store: PostgresStore, client: Queryable, tenantId: string, projectId: string): Promise<number> {
  const { rows: [{ used }] } = await client.query(`SELECT coalesce(sum(octet_length(raw_mime)),0)::bigint AS used FROM postry_inbound_messages
    WHERE tenant_id=$1 AND project_id=$2`, [tenantId, projectId]);
  return Number(used);
}
