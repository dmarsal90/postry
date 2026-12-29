// PostgreSQL: submitting and reading outbound mail.
import { scopedKey } from '../access.js';
import { randomUUID } from 'node:crypto';
import { recipientsOf, suppressedError, dueAt, envelopeOf, withEnvelope, httpError, pageCursor, payloadHash, validateIdempotencyKey, validateLimit, validateMessage } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, Paging, SendInput } from '../../types/common.js';
import { timestamp, openBodies, requireOwner, requireVerifiedDomain, transaction, senderRoute } from './context.js';
import { requireAllowedSender } from '../access.js';
import type { PoolClient } from 'pg';
import type { MessageContent } from '../rules.js';
import type { Owner } from './context.js';
import { storeAttachments } from './attachments.js';
import { suppressedAmong } from './suppressions.js';
import { withholdCode } from '../forwarding-rules.js';
import type { PostgresStore } from '../postgres-store.js';

export async function send(store: PostgresStore, input: SendInput) {
  const owner = await requireOwner(store, input?.apiKey, 'send', true);
  return sendFrom(store, owner, input);
}

// The send itself, for callers that already know who is sending: the API and the forwarding worker.
export async function sendFrom(store: PostgresStore, owner: Owner, input: Omit<SendInput, 'apiKey'>) {
  const message = { ...validateMessage(input), idempotencyKey: scopedKey(owner.member, validateIdempotencyKey(input.idempotencyKey)) };
  await requireVerifiedDomain(store, owner, message.from, 'sender');
  const hash = payloadHash(message);
  const client = await store.pool.connect();
  const id = randomUUID();
  try {
    await client.query('BEGIN');
    if (message.idempotencyKey) {
      const existing = await client.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
        WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, message.idempotencyKey]);
      if (existing.rowCount) {
        if (existing.rows[0].payloadHash !== hash) throw httpError('idempotency key was already used with a different payload', 409);
        await client.query('COMMIT');
        return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
      }
    }
    const status = await queueMessage(store, client, owner, id, message, hash);
    await client.query('COMMIT');
    return { id, status, duplicate: false };
  } catch (error: any) {
    await client.query('ROLLBACK');
    if (error.code === '23505' && message.idempotencyKey) {
      const existing = await store.pool.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
        WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, message.idempotencyKey]);
      if (existing.rowCount && existing.rows[0].payloadHash === hash) return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
      if (existing.rowCount) throw httpError('idempotency key was already used with a different payload', 409);
    }
    throw error;
  } finally { client.release(); }
}

// Inside the caller's transaction: the quota check, the stored message, its job and the queued event.
export async function queueMessage(store: PostgresStore, client: PoolClient, owner: Owner, messageId: string, message: MessageContent & { idempotencyKey: string | null }, hash: string): Promise<string> {
  const blocked = await suppressedAmong(client, owner, recipientsOf(message));
  if (blocked.length) throw suppressedError(blocked);
  const via = await senderRoute(store, owner, message.from, client);
  // Over SMTP bcc stays in the envelope; the provider APIs read recipients from the headers.
  if (via && via.provider !== 'smtp' && message.bcc?.length) throw httpError('bcc is not supported through a connected account');
  const due = dueAt(message);
  const status = due ? 'scheduled' : 'queued';
  // Locking the project row serializes the count with the insert that follows it.
  await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
  const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
    WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
  if (pending.rows[0].count >= store.maxPendingJobs) throw httpError('PostgreSQL queue is full', 503);
  await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,extra_json)
    VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$12,$9,$10,$11::jsonb)`,
  [messageId, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject,
    store.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenantId, owner.projectId)),
    store.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenantId, owner.projectId)), message.idempotencyKey, hash, JSON.stringify({ ...envelopeOf(message), ...(via ? { via } : {}) }), status]);
  if (message.attachments) await storeAttachments(store, client, owner, messageId, message.attachments);
  await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status,created_at,available_at)
    VALUES($1,$2,$3,$4::jsonb,'queued',COALESCE($5::timestamptz,clock_timestamp()),COALESCE($5::timestamptz,clock_timestamp()))`,
  [randomUUID(), owner.tenantId, owner.projectId, JSON.stringify({ messageId }), due]);
  const event = { id: randomUUID(), type: `message.${status}`, createdAt: timestamp(), data: { messageId } };
  await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
    [event.id, owner.tenantId, owner.projectId, messageId, event.type, JSON.stringify(event)]);
  return status;
}

// Only a message no worker has started on can still be cancelled.
export async function cancel(store: PostgresStore, { apiKey, id }: ById) {
  const owner = await requireOwner(store, apiKey, 'send');
  const scope = [owner.tenantId, owner.projectId, String(id)];
  return transaction(store, async (client) => {
    const message = await client.query('SELECT status FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', scope);
    if (!message.rowCount) throw httpError('message not found', 404);
    if (message.rows[0].status === 'cancelled') return { id: String(id), status: 'cancelled' };
    const stopped = await client.query(`UPDATE postry_jobs SET status='cancelled',completed_at=clock_timestamp()
      WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId'=$3 AND status='queued'
      AND NOT EXISTS (SELECT 1 FROM postry_delivery_recipients r WHERE r.tenant_id=$1 AND r.project_id=$2 AND r.message_id::text=$3)`, scope);
    if (!stopped.rowCount) throw httpError('message can no longer be cancelled', 409);
    await client.query("UPDATE postry_messages SET status='cancelled' WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3", scope);
    const event = { id: randomUUID(), type: 'message.cancelled', createdAt: timestamp(), data: { messageId: String(id) } };
    await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
      [event.id, ...scope, event.type, JSON.stringify(event)]);
    return { id: String(id), status: 'cancelled' };
  });
}

// Sends a failed message again, to the recipients that did not get it. An uncertain one goes through resolveDelivery.
export async function replay(store: PostgresStore, { apiKey, id }: ById) {
  const owner = await requireOwner(store, apiKey, 'send');
  const scope = [owner.tenantId, owner.projectId, String(id)];
  return transaction(store, async (client) => {
    const message = await client.query('SELECT status,from_address FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3 FOR UPDATE', scope);
    if (!message.rowCount) throw httpError('message not found', 404);
    requireAllowedSender(owner.restrictions ?? {}, message.rows[0].from_address);
    if (!['failed', 'bounced', 'partial_bounce'].includes(message.rows[0].status)) throw httpError('only a failed or bounced message can be replayed', 409);
    const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
    if (pending.rows[0].count >= store.maxPendingJobs) throw httpError('PostgreSQL queue is full', 503);
    await client.query("UPDATE postry_delivery_recipients SET status='queued',updated_at=clock_timestamp() WHERE tenant_id=$1 AND project_id=$2 AND message_id::text=$3 AND status='bounced'", scope);
    await client.query(`UPDATE postry_jobs SET status='queued',attempts=0,created_at=clock_timestamp(),available_at=clock_timestamp(),completed_at=NULL,last_error_code=NULL
      WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId'=$3`, scope);
    await client.query("UPDATE postry_messages SET status='queued' WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3", scope);
    const event = { id: randomUUID(), type: 'message.replayed', createdAt: timestamp(), data: { messageId: String(id) } };
    await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
      [event.id, ...scope, event.type, JSON.stringify(event)]);
    return { id: String(id), status: 'queued' };
  });
}

export async function listMessages(store: PostgresStore, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const result = await store.pool.query(`SELECT id,from_address AS "from",to_json AS "to",extra_json AS extra,subject,status,created_at AS "createdAt"
    FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
  return result.rows.map((row) => withEnvelope(row));
}

export async function getMessage(store: PostgresStore, { apiKey, id }: ById) {
  const owner = await requireOwner(store, apiKey, 'read');
  const result = await store.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,extra_json AS extra,status,
    created_at AS "createdAt",idempotency_key AS key FROM postry_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`, [String(id), owner.tenantId, owner.projectId]);
  if (!result.rowCount) throw httpError('message not found', 404);
  const { key, ...message } = result.rows[0];
  return withholdCode(key, withEnvelope(openBodies(store, message, 'messages', message.id, owner.tenantId, owner.projectId)));
}
