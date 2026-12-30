// SQLite: events and webhooks.
import { validateLimit } from '../rules.js';
import { postWebhook, webhookRetryDelay } from '../webhook.js';
import { dispatchDestinations } from './webhooks.js';
import { now, badRequest, page, assertOpen, authenticate } from './context.js';
export function listEvents(store, { apiKey, limit = 50, before, beforeId, messageId } = {}) {
    assertOpen(store);
    const cursor = page(before, beforeId, 'created_at');
    const owner = authenticate(store, apiKey, 'read');
    if (!owner)
        throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    validateLimit(limit);
    const about = messageId === undefined ? null : String(messageId);
    if (about !== null && !store.db.prepare('SELECT 1 FROM messages WHERE id=? AND tenant_id=? AND project_id=?').get(about, owner.tenant_id, owner.project_id)) {
        throw Object.assign(new Error('message not found'), { statusCode: 404 });
    }
    return store.db.prepare(`SELECT id,event_type AS type,payload_json AS payload,status,attempts,created_at AS createdAt,delivered_at AS deliveredAt
    FROM delivery_events WHERE tenant_id=? AND project_id=? AND (? IS NULL OR message_id=?) ${cursor.sql} ${cursor.order} LIMIT ?`)
        .all(owner.tenant_id, owner.project_id, about, about, ...cursor.args, limit).map((row) => {
        const payload = JSON.parse(row.payload);
        return { ...row, payload, data: payload.data };
    });
}
export async function dispatchEvents(store, { limit = 20, nowMs = Date.now() } = {}) {
    assertOpen(store);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100)
        throw badRequest('limit must be an integer from 1 to 100');
    return await dispatchLoopback(store, limit, nowMs) + await dispatchDestinations(store, limit, nowMs);
}
export async function dispatchLoopback(store, limit = 20, nowMs = Date.now()) {
    if (!store.webhook || store.dispatchingEvents)
        return 0;
    store.dispatchingEvents = true;
    try {
        const due = new Date(nowMs).toISOString();
        const events = store.db.prepare("SELECT id,payload_json,attempts FROM delivery_events WHERE tenant_id=? AND project_id=? AND status='queued' AND available_at<=? ORDER BY created_at LIMIT ?")
            .all(store.webhook.tenantId, store.webhook.projectId, due, limit);
        let delivered = 0;
        for (const event of events) {
            const ok = await postWebhook(store.webhook, event.id, event.payload_json);
            const attempts = event.attempts + 1;
            if (ok) {
                store.db.prepare("UPDATE delivery_events SET status='sent',attempts=?,delivered_at=? WHERE id=? AND status='queued'")
                    .run(attempts, now(), event.id);
                delivered += 1;
            }
            else {
                const exhausted = attempts >= (store.webhook.maxAttempts ?? 5);
                const delay = webhookRetryDelay(attempts);
                store.db.prepare('UPDATE delivery_events SET status=?,attempts=?,available_at=? WHERE id=? AND status=\'queued\'')
                    .run(exhausted ? 'failed' : 'queued', attempts, new Date(nowMs + delay).toISOString(), event.id);
            }
        }
        return delivered;
    }
    finally {
        store.dispatchingEvents = false;
    }
}
