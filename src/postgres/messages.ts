// PostgreSQL: submitting and reading outbound mail.
import { randomUUID } from 'node:crypto';
import { envelopeOf, withEnvelope, httpError, pageCursor, payloadHash, validateIdempotencyKey, validateLimit, validateMessage } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, Paging, SendInput } from '../../types/common.js';
import { timestamp, openBodies, requireOwner, requireVerifiedDomain } from './context.js';
import type { PoolClient } from 'pg';
import type { MessageContent } from '../rules.js';
import type { Owner } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export async function send(store: PostgresStore, input: SendInput) {
  const owner = await requireOwner(store, input?.apiKey, 'send');
  const message = { ...validateMessage(input), idempotencyKey: validateIdempotencyKey(input.idempotencyKey) };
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
    await queueMessage(store, client, owner, id, message, hash);
    await client.query('COMMIT');
    return { id, status: 'queued', duplicate: false };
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
export async function queueMessage(store: PostgresStore, client: PoolClient, owner: Owner, messageId: string, message: MessageContent & { idempotencyKey: string | null }, hash: string): Promise<void> {
  // Locking the project row serializes the count with the insert that follows it.
  await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
  const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
    WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
  if (pending.rows[0].count >= store.maxPendingJobs) throw httpError('PostgreSQL queue is full', 503);
  await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,extra_json)
    VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued',$9,$10,$11::jsonb)`,
  [messageId, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject,
    store.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenantId, owner.projectId)),
    store.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenantId, owner.projectId)), message.idempotencyKey, hash, JSON.stringify(envelopeOf(message))]);
  await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status)
    VALUES($1,$2,$3,$4::jsonb,'queued')`, [randomUUID(), owner.tenantId, owner.projectId, JSON.stringify({ messageId })]);
  const event = { id: randomUUID(), type: 'message.queued', createdAt: timestamp(), data: { messageId } };
  await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
    [event.id, owner.tenantId, owner.projectId, messageId, event.type, JSON.stringify(event)]);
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
    created_at AS "createdAt" FROM postry_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`, [String(id), owner.tenantId, owner.projectId]);
  if (!result.rowCount) throw httpError('message not found', 404);
  return withEnvelope(openBodies(store, result.rows[0], 'messages', result.rows[0].id, owner.tenantId, owner.projectId));
}
