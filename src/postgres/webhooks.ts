// PostgreSQL: the webhook destinations of a project and their deliveries. A trigger queues one delivery per destination for every event.
import { randomUUID } from 'node:crypto';
import { httpError, pageCursor, validateLimit } from '../rules.js';
import { encryptionContext } from '../vault.js';
import { deliveryRetryDelay, destinationUrl, MAX_DELIVERY_ATTEMPTS, MAX_WEBHOOKS, newWebhookSecret, PER_DESTINATION, rotatedSecrets, postClaimed, sendToDestination, verifyDestination, type Secrets } from '../webhook.js';
import type { ById, Keyed, WebhookDeliveryPaging } from '../../types/common.js';
import { deleteOne, requireOwner, transaction, type Owner } from './context.js';
import { keyAdmin } from './operations.js';
import type { PostgresStore } from '../postgres-store.js';

// Whoever changes a destination decides who receives every event of the project from then on, so it takes what creating a key takes.
async function webhookAdmin(store: PostgresStore, apiKey: string | undefined): Promise<Owner> {
  await keyAdmin(store, apiKey);
  return requireOwner(store, apiKey, 'manage');
}

const context = (id: string, tenantId: string, projectId: string) => encryptionContext('webhooks', id, 'secret', tenantId, projectId);

async function ownWebhook(store: PostgresStore, owner: Owner, id: string, client: { query: PostgresStore['pool']['query'] } = store.pool, lock = ''): Promise<{ id: string; secret: string }> {
  const { rows: [row] } = await client.query(`SELECT id,secret FROM postry_webhooks WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3 ${lock}`, [String(id), owner.tenantId, owner.projectId]);
  if (!row) throw httpError('webhook not found', 404);
  return row;
}

export async function createWebhook(store: PostgresStore, { apiKey, url }: Keyed & { url: string }) {
  const owner = await webhookAdmin(store, apiKey);
  const target = destinationUrl(url);
  const id = randomUUID();
  const secret = newWebhookSecret();
  const scope = [owner.tenantId, owner.projectId] as const;
  const assertRoomFor = async (client: { query: PostgresStore['pool']['query'] }) => {
    const { rows: [current] } = await client.query('SELECT count(*) AS count,count(*) FILTER (WHERE url=$3) AS same FROM postry_webhooks WHERE tenant_id=$1 AND project_id=$2', [...scope, target]);
    if (Number(current.count) >= MAX_WEBHOOKS) throw httpError('webhook limit reached', 429);
    if (Number(current.same)) throw httpError('this url is already a webhook', 409);
  };
  await assertRoomFor(store.pool);
  await verifyDestination(store, scope.join('/'), target, secret, store.webhookDestinations);
  const createdAt = await transaction(store, async (client) => {
    // Serialises creations of one project, so two of them cannot both take the last place.
    await client.query('SELECT 1 FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [...scope]);
    await assertRoomFor(client);
    const { rows: [row] } = await client.query('INSERT INTO postry_webhooks(id,tenant_id,project_id,url,secret) VALUES($1,$2,$3,$4,$5) RETURNING created_at AS "createdAt"',
      [id, ...scope, target, store.vault.seal(JSON.stringify({ current: secret }), context(id, owner.tenantId, owner.projectId))]);
    return row.createdAt;
  });
  return { id, url: target, createdAt, secret };
}

export async function listWebhooks(store: PostgresStore, { apiKey }: Keyed = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  return (await store.pool.query('SELECT id,url,created_at AS "createdAt" FROM postry_webhooks WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at,id', [owner.tenantId, owner.projectId])).rows;
}

export async function rotateWebhookSecret(store: PostgresStore, { apiKey, id }: ById) {
  const owner = await webhookAdmin(store, apiKey);
  const secret = await transaction(store, async (client) => {
    const row = await ownWebhook(store, owner, id, client, 'FOR UPDATE');
    const scope = context(row.id, owner.tenantId, owner.projectId);
    const next = rotatedSecrets(JSON.parse(store.vault.open(row.secret, scope)) as Secrets);
    await client.query('UPDATE postry_webhooks SET secret=$2 WHERE id=$1', [row.id, store.vault.seal(JSON.stringify(next), scope)]);
    return next.current;
  });
  return { id: String(id), secret };
}

export async function deleteWebhook(store: PostgresStore, { apiKey, id }: ById) {
  await webhookAdmin(store, apiKey);
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM postry_webhooks WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', id, 'webhook');
}

export async function listWebhookDeliveries(store: PostgresStore, { apiKey, id, status, limit = 50, before, beforeId }: WebhookDeliveryPaging) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id: afterId } = pageCursor(before, beforeId);
  const webhook = await ownWebhook(store, owner, id);
  return (await store.pool.query(`SELECT * FROM (SELECT d.event_id::text AS id,e.event_type AS type,d.status,d.attempts,d.response_code AS "responseCode",d.updated_at AS "updatedAt"
    FROM postry_webhook_deliveries d JOIN postry_events e ON e.id=d.event_id WHERE d.webhook_id=$1 AND ($5::text IS NULL OR d.status=$5)) delivery
    WHERE $3::timestamptz IS NULL OR "updatedAt"<$3 OR ("updatedAt"=$3 AND id COLLATE "C"<$4) ORDER BY "updatedAt" DESC, id COLLATE "C" DESC LIMIT $2`,
  [webhook.id, limit, time, afterId, status ?? null])).rows;
}

export async function retryWebhookDelivery(store: PostgresStore, { apiKey, id, eventId }: ById & { eventId: string }) {
  const webhook = await ownWebhook(store, await webhookAdmin(store, apiKey), id);
  const result = await store.pool.query(`UPDATE postry_webhook_deliveries SET status='queued',attempts=0,available_at=clock_timestamp(),updated_at=clock_timestamp()
    WHERE webhook_id=$1 AND event_id::text=$2 AND status='failed'`, [webhook.id, String(eventId)]);
  if (!result.rowCount) throw httpError('failed delivery not found', 404);
  return { retried: true };
}

// Claim rows briefly, then perform HTTP without holding a database transaction. At most a few deliveries per idle
// destination, in turns between projects, posted in parallel.
export async function dispatchDestinations(store: PostgresStore, limit: number, nowMs: number): Promise<number> {
  const busy = store.busyWebhooks;
  const leaseOwner = randomUUID();
  const { rows } = await store.pool.query(`WITH ranked AS (
      SELECT d.event_id,d.webhook_id,row_number() OVER (PARTITION BY d.webhook_id ORDER BY d.available_at) AS nth,
        row_number() OVER (PARTITION BY w.tenant_id,w.project_id ORDER BY d.available_at) AS turn
      FROM postry_webhook_deliveries d JOIN postry_webhooks w ON w.id=d.webhook_id
      WHERE ((d.status='queued' AND d.available_at<$1) OR (d.status='sending' AND d.lease_until<=$2)) AND d.webhook_id::text<>ALL($6::text[])
    ), due AS (
      SELECT d.event_id,d.webhook_id FROM postry_webhook_deliveries d JOIN ranked r ON r.event_id=d.event_id AND r.webhook_id=d.webhook_id
      WHERE r.nth<=$7 AND ((d.status='queued' AND d.available_at<$1) OR (d.status='sending' AND d.lease_until<=$2))
      ORDER BY r.turn LIMIT $3 FOR UPDATE OF d SKIP LOCKED
    )
    UPDATE postry_webhook_deliveries AS d SET status='sending',lease_owner=$4,lease_until=$5
    FROM due, postry_events e, postry_webhooks w
    WHERE d.event_id=due.event_id AND d.webhook_id=due.webhook_id AND e.id=d.event_id AND w.id=d.webhook_id
    RETURNING d.event_id AS "eventId",d.webhook_id AS "webhookId",d.attempts,e.payload::text AS body,w.url,w.secret,w.tenant_id AS "tenantId",w.project_id AS "projectId"`,
  // PostgreSQL keeps finer time than Date: everything inside the current millisecond is due.
  [new Date(nowMs + 1).toISOString(), new Date(nowMs).toISOString(), limit, leaseOwner, new Date(nowMs + 60_000).toISOString(), [...busy], PER_DESTINATION]);
  return postClaimed(rows, busy, async (row) => {
    const secrets = JSON.parse(store.vault.open(row.secret, context(row.webhookId, row.tenantId, row.projectId))) as Secrets;
    const { ok, code } = await sendToDestination(row.url, secrets, row.eventId, row.body, store.webhookDestinations);
    const attempts = row.attempts + 1;
    const status = ok ? 'sent' : attempts >= MAX_DELIVERY_ATTEMPTS ? 'failed' : 'queued';
    const updated = await store.pool.query(`UPDATE postry_webhook_deliveries SET status=$4,attempts=$5,response_code=$6,available_at=$7,updated_at=clock_timestamp(),lease_owner=NULL,lease_until=NULL
      WHERE event_id=$1 AND webhook_id=$2 AND status='sending' AND lease_owner=$3`,
    [row.eventId, row.webhookId, leaseOwner, status, attempts, code, new Date(nowMs + (ok ? 0 : deliveryRetryDelay(attempts))).toISOString()]);
    return ok && Boolean(updated.rowCount);
  });
}
