// PostgreSQL: jobs, leases and the worker loop.
import { randomUUID } from 'node:crypto';
import { dispatchDestinations } from './webhooks.js';
import { dispatchLoopback } from './events.js';
import { safeCode } from '../inbound-smtp.js';
import { createMimeMessage } from '../mime.js';
import { withEnvelope, recipientsOf, httpError } from '../rules.js';
import { encryptionContext } from '../vault.js';
import { timestamp, openBodies, requireOwner } from './context.js';
import { loadAttachments } from './attachments.js';
import { storedBytes } from './inbound-store.js';
export function startWorker(store, { workerId = randomUUID(), pollIntervalMs = 250, leaseMs = 30_000, onError = () => { } } = {}) {
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10 || pollIntervalMs > 60_000)
        throw httpError('pollIntervalMs is invalid');
    let stopped = false;
    let timer;
    let inFlight = null;
    const posting = new Set();
    // Webhook destinations run beside the queue: however slow one is, mail does not wait for it.
    const postWebhooks = () => {
        const run = dispatchDestinations(store, 20, Date.now())
            .catch((error) => { try {
            onError({ code: safeCode(error, 'worker_error') });
        }
        catch { } })
            .finally(() => posting.delete(run));
        posting.add(run);
    };
    const worker = { close: async () => { stopped = true; clearTimeout(timer); store.workers.delete(worker); await Promise.all([inFlight, ...posting]); } };
    const tick = async () => {
        if (stopped)
            return;
        inFlight = (async () => {
            postWebhooks();
            if (Date.now() - store.revalidatedAt >= 60 * 60 * 1000) {
                store.revalidatedAt = Date.now();
                await store.revalidateDomains();
            }
            for (let processed = 0; processed < 50 && !stopped; processed += 1) {
                const job = await store.claimMessage({ workerId, leaseMs });
                if (!job)
                    break;
                if (store.smtpTransport || store.providerSending)
                    await store.deliverClaimed(job);
                else
                    await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
            }
            if (!stopped)
                await store.forwardPending();
            if (!stopped)
                await dispatchLoopback(store);
        })().catch((error) => {
            try {
                onError({ code: safeCode(error, 'worker_error') });
            }
            catch { }
        });
        await inFlight;
        inFlight = null;
        if (!stopped)
            timer = setTimeout(tick, pollIntervalMs);
    };
    store.workers.add(worker);
    tick();
    return worker;
}
export async function claimMessage(store, options = {}) {
    const job = await store.queue.claim({ ...options, onExhausted: async (client, dead) => {
            const scope = [dead.tenant_id, dead.project_id, dead.payload.messageId];
            // Anything that was mid-transmission may have been delivered.
            await client.query(`UPDATE postry_messages m SET status=CASE WHEN EXISTS (SELECT 1 FROM postry_delivery_recipients r WHERE r.message_id=m.id
      AND r.status IN ('sending','delivery_uncertain')) THEN 'delivery_uncertain' ELSE 'failed' END WHERE m.tenant_id=$1 AND m.project_id=$2 AND m.id=$3`, scope);
            await client.query(`UPDATE postry_delivery_recipients SET status='delivery_uncertain' WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='sending'`, scope);
            const { rows: [message] } = await client.query('SELECT status FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND id=$3', scope);
            const id = randomUUID();
            const event = { id, type: `message.${message.status}`, createdAt: timestamp(), data: { messageId: dead.payload.messageId, status: message.status, code: 'lease_expired' } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [id, ...scope, event.type, JSON.stringify(event)]);
        } });
    if (!job)
        return null;
    const result = await store.pool.query(`SELECT id,from_address AS "from",to_json AS "to",extra_json AS extra,subject,text_body AS text,html_body AS html
    FROM postry_messages WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [job.payload.messageId, job.tenant_id, job.project_id]);
    if (!result.rowCount) {
        await store.queue.fail({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId,
            errorCode: 'message_missing', retryDelayMs: 0 });
        throw new Error('queued message payload could not be found in its tenant/project scope');
    }
    return { ...job, attempts: job.attempts, leaseMs: options.leaseMs ?? 30_000,
        message: { ...withEnvelope(openBodies(store, result.rows[0], 'messages', result.rows[0].id, job.tenant_id, job.project_id)),
            attachments: await loadAttachments(store, store.pool, { tenantId: job.tenant_id, projectId: job.project_id }, result.rows[0].id) } };
}
// Local capture reaches the recipients that are mailboxes of the sending project; it never crosses projects.
export async function deliverToLocalMailboxes(store, client, { tenantId, projectId }, row) {
    const message = { ...row.extra, attachments: await loadAttachments(store, client, { tenantId, projectId }, row.id), from: row.from, to: row.to, subject: row.subject,
        text: store.vault.open(row.textBody, encryptionContext('messages', row.id, 'text_body', tenantId, projectId)),
        html: store.vault.open(row.htmlBody, encryptionContext('messages', row.id, 'html_body', tenantId, projectId)) };
    const rawMime = Buffer.from(createMimeMessage(message, { messageId: row.id }));
    const storedMimeBytes = store.vault.sealBytes(rawMime, encryptionContext('inbound_messages', row.id, 'raw_mime', tenantId, projectId)).length;
    const { rows: boxes } = await client.query(`SELECT id FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND lower(address)=ANY($3)
    UNION SELECT mailbox_id FROM postry_mailbox_aliases WHERE tenant_id=$1 AND project_id=$2 AND lower(address)=ANY($3)`, [tenantId, projectId, recipientsOf(message).map((value) => value.toLowerCase())]);
    for (const { id } of boxes) {
        if (await storedBytes(store, client, tenantId, projectId) + storedMimeBytes > store.limits.storedBytes)
            break;
        await store.storeInbound({ tenantId, projectId, mailboxId: id, envelopeFrom: row.from, subject: row.subject, text: message.text, html: message.html,
            rawMime, messageId: `<${row.id}@postry.local>`, _client: client });
    }
}
export async function completeMessage(store, { tenantId, projectId, jobId, workerId, status = 'captured_local' }) {
    if (!['captured_local', 'accepted_by_smtp', 'partial_bounce', 'bounced'].includes(status))
        throw httpError('status is invalid');
    const client = await store.pool.connect();
    try {
        await client.query('BEGIN');
        // Serialize project quota checks for local captures before changing job state.
        if (status === 'captured_local') {
            await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [tenantId, projectId]);
        }
        const result = await client.query(`UPDATE postry_jobs SET status='completed',completed_at=clock_timestamp(),lease_owner=NULL,
      lease_expires_at=NULL,last_error_code=NULL WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND status='processing'
      AND lease_owner=$4 AND lease_expires_at>clock_timestamp() RETURNING payload`, [jobId, tenantId, projectId, workerId]);
        if (!result.rowCount) {
            await client.query('ROLLBACK');
            return false;
        }
        const updated = await client.query(`UPDATE postry_messages SET status=$1 WHERE id=$2 AND tenant_id=$3 AND project_id=$4
      RETURNING id,from_address AS "from",to_json AS "to",extra_json AS extra,subject,text_body AS "textBody",html_body AS "htmlBody"`, [status, result.rows[0].payload.messageId, tenantId, projectId]);
        if (!updated.rowCount)
            throw new Error('completed PostgreSQL job has no scoped message');
        if (status === 'captured_local')
            await deliverToLocalMailboxes(store, client, { tenantId, projectId }, updated.rows[0]);
        const eventId = randomUUID();
        const type = status === 'captured_local' ? 'message.captured_local' : `message.${status}`;
        const event = { id: eventId, type, createdAt: timestamp(), data: { messageId: result.rows[0].payload.messageId, status } };
        await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [eventId, tenantId, projectId, result.rows[0].payload.messageId, type, JSON.stringify(event)]);
        await client.query('COMMIT');
        return true;
    }
    catch (error) {
        await client.query('ROLLBACK');
        throw error;
    }
    finally {
        client.release();
    }
}
export async function failMessage(store, { tenantId, projectId, jobId, workerId, errorCode = 'processing_failed', retryDelayMs = 1000, maxAttempts = store.maxAttempts, terminalStatus = 'failed' }) {
    if (!/^[a-z0-9_]{1,50}$/.test(errorCode))
        throw httpError('errorCode is invalid');
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000)
        throw httpError('retryDelayMs is invalid');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100)
        throw httpError('maxAttempts is invalid');
    if (!['failed', 'bounced'].includes(terminalStatus))
        throw httpError('terminalStatus is invalid');
    const client = await store.pool.connect();
    try {
        await client.query('BEGIN');
        const result = await client.query(`UPDATE postry_jobs SET
      status=CASE WHEN attempts>=$1 OR created_at<=clock_timestamp()-($8 * interval '1 millisecond') THEN 'failed' ELSE 'queued' END,
      available_at=clock_timestamp()+($2 * interval '1 millisecond'),last_error_code=$3,lease_owner=NULL,lease_expires_at=NULL,
      completed_at=CASE WHEN attempts>=$1 OR created_at<=clock_timestamp()-($8 * interval '1 millisecond') THEN clock_timestamp() ELSE NULL END
      WHERE id=$4 AND tenant_id=$5 AND project_id=$6 AND status='processing' AND lease_owner=$7
        AND lease_expires_at>clock_timestamp() RETURNING status,attempts,payload`, [maxAttempts, retryDelayMs, errorCode, jobId, tenantId, projectId, workerId, store.retryWindowMs]);
        if (!result.rowCount) {
            await client.query('ROLLBACK');
            return null;
        }
        if (result.rows[0].status === 'failed') {
            const updated = await client.query(`UPDATE postry_messages SET status=$4
        WHERE id=$1 AND tenant_id=$2 AND project_id=$3`, [result.rows[0].payload.messageId, tenantId, projectId, terminalStatus]);
            if (!updated.rowCount)
                throw new Error('failed PostgreSQL job has no scoped message');
            const eventId = randomUUID();
            const eventType = terminalStatus === 'bounced' ? 'message.bounced' : 'message.failed';
            const event = { id: eventId, type: eventType, createdAt: timestamp(), data: { messageId: result.rows[0].payload.messageId, errorCode } };
            await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)', [eventId, tenantId, projectId, result.rows[0].payload.messageId, eventType, JSON.stringify(event)]);
        }
        await client.query('COMMIT');
        return { status: result.rows[0].status, attempts: result.rows[0].attempts };
    }
    catch (error) {
        await client.query('ROLLBACK');
        throw error;
    }
    finally {
        client.release();
    }
}
export async function queueStats(store, { apiKey } = {}) {
    const owner = await requireOwner(store, apiKey, 'read');
    return store.queue.stats(owner);
}
