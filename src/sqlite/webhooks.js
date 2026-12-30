// SQLite: the webhook destinations of a project and their deliveries. A trigger queues one delivery per destination for every event.
import { randomUUID } from 'node:crypto';
import { httpError, validateLimit } from '../rules.js';
import { encryptionContext } from '../vault.js';
import { deliveryRetryDelay, destinationUrl, MAX_DELIVERY_ATTEMPTS, MAX_WEBHOOKS, newWebhookSecret, PER_DESTINATION, rotatedSecrets, postClaimed, sendToDestination, verifyDestination } from '../webhook.js';
import { deleteOne, json, now, page, requireOwner, transaction } from './context.js';
import { keyAdmin } from './operations.js';
// Whoever changes a destination decides who receives every event of the project from then on, so it takes what creating a key takes.
function webhookAdmin(store, apiKey) {
    keyAdmin(store, apiKey);
    return requireOwner(store, apiKey, 'manage');
}
const context = (id, tenantId, projectId) => encryptionContext('webhooks', id, 'secret', tenantId, projectId);
function ownWebhook(store, owner, id) {
    const row = store.db.prepare('SELECT id,secret FROM webhooks WHERE id=? AND tenant_id=? AND project_id=?').get(String(id), owner.tenant_id, owner.project_id);
    if (!row)
        throw httpError('webhook not found', 404);
    return row;
}
export async function createWebhook(store, { apiKey, url }) {
    const owner = webhookAdmin(store, apiKey);
    const target = destinationUrl(url);
    const id = randomUUID();
    const secret = newWebhookSecret();
    const createdAt = now();
    const scope = [owner.tenant_id, owner.project_id];
    const assertRoomFor = () => {
        if (store.db.prepare('SELECT count(*) AS count FROM webhooks WHERE tenant_id=? AND project_id=?').get(...scope).count >= MAX_WEBHOOKS)
            throw httpError('webhook limit reached', 429);
        if (store.db.prepare('SELECT 1 FROM webhooks WHERE tenant_id=? AND project_id=? AND url=?').get(...scope, target))
            throw httpError('this url is already a webhook', 409);
    };
    assertRoomFor();
    await verifyDestination(store, scope.join('/'), target, secret, store.webhookDestinations);
    transaction(store, () => {
        assertRoomFor();
        store.db.prepare('INSERT INTO webhooks(id,tenant_id,project_id,url,secret,created_at) VALUES(?,?,?,?,?,?)')
            .run(id, ...scope, target, store.vault.seal(json({ current: secret }), context(id, owner.tenant_id, owner.project_id)), createdAt);
    });
    return { id, url: target, createdAt, secret };
}
export function listWebhooks(store, { apiKey } = {}) {
    const owner = requireOwner(store, apiKey, 'read');
    return store.db.prepare('SELECT id,url,created_at AS createdAt FROM webhooks WHERE tenant_id=? AND project_id=? ORDER BY created_at,rowid').all(owner.tenant_id, owner.project_id);
}
export function rotateWebhookSecret(store, { apiKey, id }) {
    const owner = webhookAdmin(store, apiKey);
    const secret = transaction(store, () => {
        const row = ownWebhook(store, owner, id);
        const scope = context(row.id, owner.tenant_id, owner.project_id);
        const next = rotatedSecrets(JSON.parse(store.vault.open(row.secret, scope)));
        store.db.prepare('UPDATE webhooks SET secret=? WHERE id=?').run(store.vault.seal(json(next), scope), row.id);
        return next.current;
    });
    return { id: String(id), secret };
}
export function deleteWebhook(store, { apiKey, id }) {
    webhookAdmin(store, apiKey);
    return deleteOne(store, apiKey, 'manage', 'DELETE FROM webhooks WHERE tenant_id=? AND project_id=? AND id=?', id, 'webhook');
}
export function listWebhookDeliveries(store, { apiKey, id, status, limit = 50, before, beforeId }) {
    const owner = requireOwner(store, apiKey, 'read');
    validateLimit(limit);
    const cursor = page(before, beforeId, 'updatedAt');
    const webhook = ownWebhook(store, owner, id);
    return store.db.prepare(`SELECT * FROM (SELECT d.event_id AS id,e.event_type AS type,d.status,d.attempts,d.response_code AS responseCode,d.updated_at AS updatedAt
    FROM webhook_deliveries d JOIN delivery_events e ON e.id=d.event_id WHERE d.webhook_id=? AND (? IS NULL OR d.status=?)) WHERE 1 ${cursor.sql} ${cursor.order} LIMIT ?`)
        .all(webhook.id, status ?? null, status ?? null, ...cursor.args, limit);
}
export function retryWebhookDelivery(store, { apiKey, id, eventId }) {
    const webhook = ownWebhook(store, webhookAdmin(store, apiKey), id);
    const at = now();
    const { changes } = store.db.prepare("UPDATE webhook_deliveries SET status='queued',attempts=0,available_at=?,updated_at=? WHERE webhook_id=? AND event_id=? AND status='failed'")
        .run(at, at, webhook.id, String(eventId));
    if (!changes)
        throw httpError('failed delivery not found', 404);
    return { retried: true };
}
// Takes at most a few deliveries per idle destination, in turns between projects, and posts them in parallel.
export async function dispatchDestinations(store, limit, nowMs) {
    const busy = store.busyWebhooks;
    const due = store.db.prepare(`SELECT * FROM (SELECT d.event_id AS eventId,d.webhook_id AS webhookId,d.attempts,e.payload_json AS body,w.url,w.secret,w.tenant_id AS tenantId,w.project_id AS projectId,
      row_number() OVER (PARTITION BY d.webhook_id ORDER BY d.available_at) AS nth,row_number() OVER (PARTITION BY w.tenant_id,w.project_id ORDER BY d.available_at) AS turn
    FROM webhook_deliveries d JOIN delivery_events e ON e.id=d.event_id JOIN webhooks w ON w.id=d.webhook_id
    WHERE d.status='queued' AND d.available_at<=? AND d.webhook_id NOT IN (SELECT value FROM json_each(?))) WHERE nth<=? ORDER BY turn LIMIT ?`)
        .all(new Date(nowMs).toISOString(), json([...busy]), PER_DESTINATION, limit);
    return postClaimed(due, busy, async (row) => {
        const secrets = JSON.parse(store.vault.open(row.secret, context(row.webhookId, row.tenantId, row.projectId)));
        const { ok, code } = await sendToDestination(row.url, secrets, row.eventId, row.body, store.webhookDestinations);
        // A store closed meanwhile leaves the delivery queued: it is sent again.
        if (store.closed)
            return false;
        const attempts = row.attempts + 1;
        const status = ok ? 'sent' : attempts >= MAX_DELIVERY_ATTEMPTS ? 'failed' : 'queued';
        store.db.prepare("UPDATE webhook_deliveries SET status=?,attempts=?,response_code=?,available_at=?,updated_at=? WHERE event_id=? AND webhook_id=? AND status='queued'")
            .run(status, attempts, code, new Date(nowMs + (ok ? 0 : deliveryRetryDelay(attempts))).toISOString(), now(), row.eventId, row.webhookId);
        return ok;
    });
}
