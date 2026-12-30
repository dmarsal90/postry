// PostgreSQL: events and webhooks.
import { randomUUID } from 'node:crypto';
import { httpError, pageCursor, validateLimit } from '../rules.js';
import { postWebhook, webhookRetryDelay } from '../webhook.js';
import type { DispatchOptions, Paging } from '../../types/common.js';
import { dispatchDestinations } from './webhooks.js';
import { requireOwner, transaction } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export async function listEvents(store: PostgresStore, { apiKey, limit = 50, before, beforeId, messageId }: Paging & { messageId?: string } = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const about = messageId === undefined ? null : String(messageId);
  if (about !== null && !(await store.pool.query('SELECT 1 FROM postry_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3', [about, owner.tenantId, owner.projectId])).rowCount) {
    throw httpError('message not found', 404);
  }
  const result = await store.pool.query(`SELECT id,event_type AS type,payload,webhook_status AS status,webhook_attempts AS attempts,created_at AS "createdAt" FROM postry_events
    WHERE tenant_id=$1 AND project_id=$2 AND ($6::text IS NULL OR message_id::text=$6)
      AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id, about]);
  return result.rows.map((row) => ({ ...row, data: row.payload.data }));
}

// Claim rows briefly, then perform HTTP without holding a database transaction.
export async function dispatchEvents(store: PostgresStore, { limit = 20, nowMs = Date.now() }: DispatchOptions = {}): Promise<number> {
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw httpError('limit must be from 1 to 100');
  return await dispatchLoopback(store, limit, nowMs) + await dispatchDestinations(store, limit, nowMs);
}

export async function dispatchLoopback(store: PostgresStore, limit = 20, nowMs = Date.now()): Promise<number> {
  if (!store.webhook) return 0;
  const leaseOwner = randomUUID();
  // The current batch is posted sequentially and each request can take five seconds.
  const leaseUntil = new Date(nowMs + (limit * 5_000) + 30_000).toISOString();
  const rows = await transaction(store, async (client) => {
    const claimed = await client.query(`WITH due AS (
        SELECT id FROM postry_events
        WHERE tenant_id=$1 AND project_id=$2 AND (
          (webhook_status='queued' AND webhook_available_at<$7) OR
          (webhook_status='sending' AND webhook_lease_until<=$3))
        ORDER BY created_at LIMIT $4 FOR UPDATE SKIP LOCKED
      )
      UPDATE postry_events AS event SET webhook_status='sending',webhook_lease_owner=$5,webhook_lease_until=$6
      FROM due WHERE event.id=due.id
      RETURNING event.id,event.payload::text AS body,event.webhook_attempts AS attempts`,
    // PostgreSQL stamps microseconds and Date only milliseconds: everything inside the current millisecond is due.
    [store.webhook!.tenantId, store.webhook!.projectId, new Date(nowMs).toISOString(), limit, leaseOwner, leaseUntil, new Date(nowMs + 1).toISOString()]);
    return claimed.rows;
  });
  let delivered = 0;
  for (const event of rows) {
    const ok = await postWebhook(store.webhook, event.id, event.body);
    const attempts = event.attempts + 1;
    const status = ok ? 'sent' : attempts >= (store.webhook.maxAttempts ?? 5) ? 'failed' : 'queued';
    const updated = await store.pool.query(`UPDATE postry_events SET webhook_status=$3,webhook_attempts=$4,webhook_available_at=$5,
      webhook_lease_owner=NULL,webhook_lease_until=NULL WHERE id=$1 AND webhook_status='sending' AND webhook_lease_owner=$2`,
    [event.id, leaseOwner, status, attempts, new Date(nowMs + (ok ? 0 : webhookRetryDelay(attempts))).toISOString()]);
    if (ok && updated.rowCount) delivered += 1;
  }
  return delivered;
}
