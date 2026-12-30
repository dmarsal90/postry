// SQLite: jobs, leases and the worker loop.
import { recipientsOf } from '../rules.js';
import { randomUUID } from 'node:crypto';
import { DEFAULT_MAX_ATTEMPTS } from '../delivery.js';
import { safeCode } from '../inbound-smtp.js';
import { createMimeMessage } from '../mime.js';
import { encryptionContext } from '../vault.js';
import { now, badRequest, assertOpen, recordEvent, authenticate } from './context.js';
import { loadAttachments } from './attachments.js';
import { insertInbound } from './inbound-store.js';
import { dispatchDestinations } from './webhooks.js';
import { dispatchLoopback } from './events.js';
// Leases that expired on the last attempt belong to jobs that keep killing their worker. Runs inside the caller's transaction.
export function failDeadLeases(store, current) {
    const maxAttempts = store.smtpTransport?.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
    for (const dead of store.db.prepare("SELECT id,tenant_id,project_id,message_id FROM jobs WHERE status='processing' AND lease_expires_at<=? AND attempts>=?").all(current, maxAttempts)) {
        store.db.prepare("UPDATE jobs SET status='failed',last_error_code='lease_expired',lease_owner=NULL,lease_expires_at=NULL,completed_at=? WHERE id=?").run(current, dead.id);
        // Anything that was mid-transmission may have been delivered.
        store.db.prepare(`UPDATE messages SET status=CASE WHEN EXISTS (SELECT 1 FROM delivery_recipients r WHERE r.message_id=messages.id
      AND r.status IN ('sending','delivery_uncertain')) THEN 'delivery_uncertain' ELSE 'failed' END WHERE id=?`).run(dead.message_id);
        store.db.prepare("UPDATE delivery_recipients SET status='delivery_uncertain' WHERE message_id=? AND status='sending'").run(dead.message_id);
        const { status } = store.db.prepare('SELECT status FROM messages WHERE id=?').get(dead.message_id);
        recordEvent(store, { tenantId: dead.tenant_id, projectId: dead.project_id, messageId: dead.message_id,
            type: `message.${status}`, data: { messageId: dead.message_id, status, code: 'lease_expired' } });
    }
}
export function claimJob(store, { workerId = randomUUID(), leaseMs = 30_000 } = {}) {
    assertOpen(store);
    if (typeof workerId !== 'string' || !workerId || workerId.length > 200)
        throw badRequest('workerId is invalid');
    if (!Number.isInteger(leaseMs) || leaseMs < 100 || leaseMs > 300_000)
        throw badRequest('leaseMs must be from 100 to 300000');
    const current = now();
    const expiresAt = new Date(Date.now() + leaseMs).toISOString();
    store.db.exec('BEGIN IMMEDIATE');
    try {
        failDeadLeases(store, current);
        const queued = store.db.prepare(`SELECT id,tenant_id,project_id,message_id,attempts,created_at FROM jobs
      WHERE status='queued' AND available_at<=? ORDER BY created_at,id LIMIT 1`).get(current);
        const expired = store.db.prepare(`SELECT id,tenant_id,project_id,message_id,attempts,created_at FROM jobs
      WHERE status='processing' AND lease_expires_at<=? ORDER BY created_at,id LIMIT 1`).get(current);
        const candidate = !queued ? expired : !expired ? queued :
            (queued.created_at < expired.created_at || (queued.created_at === expired.created_at && queued.id < expired.id) ? queued : expired);
        const job = candidate && store.db.prepare(`SELECT ? AS id,? AS tenant_id,? AS project_id,? AS message_id,? AS attempts,
      m.from_address,m.to_json,m.extra_json,m.subject,m.text_body,m.html_body
      FROM messages m WHERE m.id=? AND m.tenant_id=? AND m.project_id=?`).get(candidate.id, candidate.tenant_id, candidate.project_id, candidate.message_id, candidate.attempts, candidate.message_id, candidate.tenant_id, candidate.project_id);
        if (!job) {
            store.db.exec('COMMIT');
            return null;
        }
        const result = store.db.prepare(`UPDATE jobs SET status='processing',lease_owner=?,lease_expires_at=?,attempts=attempts+1
      WHERE id=? AND ((status='queued' AND available_at<=?) OR (status='processing' AND lease_expires_at<=?))`)
            .run(workerId, expiresAt, job.id, current, current);
        if (result.changes !== 1)
            throw new Error('job lease could not be acquired');
        store.db.exec('COMMIT');
        return {
            id: job.id,
            tenantId: job.tenant_id,
            projectId: job.project_id,
            messageId: job.message_id,
            attempts: job.attempts + 1,
            message: { ...JSON.parse(job.extra_json), attachments: loadAttachments(store, { tenantId: job.tenant_id, projectId: job.project_id }, job.message_id), from: job.from_address, to: JSON.parse(job.to_json), subject: job.subject,
                text: store.vault.open(job.text_body, encryptionContext('messages', job.message_id, 'text_body', job.tenant_id, job.project_id)),
                html: store.vault.open(job.html_body, encryptionContext('messages', job.message_id, 'html_body', job.tenant_id, job.project_id)) },
            workerId,
            leaseExpiresAt: expiresAt,
        };
    }
    catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
}
export function completeJob(store, { jobId, workerId, deliveryStatus = 'captured_local' }) {
    assertOpen(store);
    if (!['captured_local', 'accepted_by_smtp', 'partial_bounce', 'bounced'].includes(deliveryStatus))
        throw badRequest('deliveryStatus is invalid');
    const current = now();
    store.db.exec('BEGIN IMMEDIATE');
    try {
        const job = store.db.prepare(`SELECT jobs.id AS job_id,jobs.tenant_id,jobs.project_id,jobs.message_id,messages.to_json,
      messages.from_address,messages.extra_json,messages.subject,messages.text_body,messages.html_body FROM jobs
      JOIN messages ON messages.id=jobs.message_id AND messages.tenant_id=jobs.tenant_id AND messages.project_id=jobs.project_id
      WHERE jobs.id=? AND jobs.status='processing' AND jobs.lease_owner=? AND jobs.lease_expires_at>?`).get(jobId, workerId, current);
        if (!job) {
            store.db.exec('ROLLBACK');
            return false;
        }
        if (deliveryStatus === 'captured_local') {
            store.db.prepare('INSERT OR IGNORE INTO local_captures(id,tenant_id,project_id,message_id,to_json,created_at) VALUES(?,?,?,?,?,?)')
                .run(randomUUID(), job.tenant_id, job.project_id, job.message_id, job.to_json, current);
            deliverToLocalMailboxes(store, job, current);
        }
        store.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
            .run(deliveryStatus, job.message_id, job.tenant_id, job.project_id);
        const jobStatus = deliveryStatus === 'captured_local' ? 'completed_local_capture' : 'completed_remote_delivery';
        const completed = store.db.prepare('UPDATE jobs SET status=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=NULL WHERE id=? AND lease_owner=?')
            .run(jobStatus, current, job.job_id, workerId);
        if (completed.changes !== 1)
            throw new Error('job lease was lost during completion');
        recordEvent(store, { tenantId: job.tenant_id, projectId: job.project_id, messageId: job.message_id,
            type: deliveryStatus === 'captured_local' ? 'message.captured_local' : `message.${deliveryStatus}`, data: { messageId: job.message_id, status: deliveryStatus } });
        store.db.exec('COMMIT');
        return true;
    }
    catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
}
export function failJob(store, { jobId, workerId, errorCode = 'local_capture_failed', retryDelayMs = 1000, maxAttempts = 5 }) {
    assertOpen(store);
    if (!/^[a-z0-9_]{1,50}$/.test(errorCode))
        throw badRequest('errorCode is invalid');
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000)
        throw badRequest('retryDelayMs is invalid');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100)
        throw badRequest('maxAttempts is invalid');
    const current = now();
    store.db.exec('BEGIN IMMEDIATE');
    try {
        const job = store.db.prepare("SELECT tenant_id,project_id,message_id,attempts FROM jobs WHERE id=? AND status='processing' AND lease_owner=? AND lease_expires_at>?")
            .get(jobId, workerId, current);
        if (!job) {
            store.db.exec('ROLLBACK');
            return false;
        }
        const failed = job.attempts >= maxAttempts;
        const nextStatus = failed ? 'failed' : 'queued';
        const nextAvailable = new Date(Date.now() + retryDelayMs).toISOString();
        store.db.prepare('UPDATE jobs SET status=?,available_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=?,completed_at=? WHERE id=? AND lease_owner=?')
            .run(nextStatus, nextAvailable, errorCode, failed ? current : null, jobId, workerId);
        store.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?')
            .run(nextStatus, job.message_id, job.tenant_id, job.project_id);
        store.db.exec('COMMIT');
        return true;
    }
    catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
}
// Local capture reaches the recipients that are mailboxes of the sending project; it never crosses projects.
export function deliverToLocalMailboxes(store, job, current) {
    const to = JSON.parse(job.to_json);
    const message = { ...JSON.parse(job.extra_json), attachments: loadAttachments(store, { tenantId: job.tenant_id, projectId: job.project_id }, job.message_id), from: job.from_address, to, subject: job.subject,
        text: store.vault.open(job.text_body, encryptionContext('messages', job.message_id, 'text_body', job.tenant_id, job.project_id)),
        html: store.vault.open(job.html_body, encryptionContext('messages', job.message_id, 'html_body', job.tenant_id, job.project_id)) };
    const raw = Buffer.from(createMimeMessage(message, { messageId: job.message_id }));
    const boxes = new Set();
    for (const recipient of recipientsOf(message)) {
        const scope = [job.tenant_id, job.project_id, recipient.toLowerCase()];
        const box = store.db.prepare(`SELECT id FROM mailboxes WHERE tenant_id=? AND project_id=? AND lower(address)=?`).get(...scope)
            ?? store.db.prepare(`SELECT mailbox_id AS id FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND lower(address)=?`).get(...scope);
        if (box)
            boxes.add(box.id);
    }
    const content = { subject: job.subject, text: message.text, html: message.html, messageId: `<${job.message_id}@postry.local>`, inReplyTo: null, references: [] };
    const owner = { tenantId: job.tenant_id, projectId: job.project_id };
    for (const mailboxId of boxes) {
        if (!insertInbound(store, owner, mailboxId, { raw, content, envelopeFrom: job.from_address, status: 'accepted', authResults: {} }))
            break;
        recordEvent(store, { ...owner, messageId: job.message_id, type: 'inbound.received', data: { mailboxId, status: 'accepted' } });
    }
}
export function processNext(store, options = {}) {
    const job = store.claimJob(options);
    if (!job)
        return null;
    try {
        const completed = store.completeJob({ jobId: job.id, workerId: job.workerId });
        return { id: job.messageId, status: completed ? 'captured_local' : 'lease_lost' };
    }
    catch (error) {
        store.failJob({ jobId: job.id, workerId: job.workerId, errorCode: 'local_capture_failed' });
        throw error;
    }
}
export function startWorker(store, { workerId = randomUUID(), pollIntervalMs = 250, leaseMs = 30_000, onError = () => { } } = {}) {
    assertOpen(store);
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10 || pollIntervalMs > 60_000)
        throw badRequest('pollIntervalMs is invalid');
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
    const worker = { close: () => {
            stopped = true;
            clearTimeout(timer);
            store.workers.delete(worker);
            return Promise.all([inFlight, ...posting]).then(() => { });
        } };
    const tick = async () => {
        if (stopped || store.closed)
            return;
        inFlight = (async () => {
            try {
                postWebhooks();
                let processed = 0;
                while (!stopped && processed < 50) {
                    const result = store.smtpTransport || store.providerSending ? await store.deliverNext({ workerId, leaseMs }) : store.processNext({ workerId, leaseMs });
                    if (!result)
                        break;
                    processed += 1;
                    await dispatchLoopback(store);
                }
                if (!stopped)
                    await store.forwardPending();
                if (!stopped)
                    await dispatchLoopback(store);
                // After the queue: the first tick must reach it synchronously.
                if (!stopped && Date.now() - store.revalidatedAt >= 60 * 60 * 1000) {
                    store.revalidatedAt = Date.now();
                    await store.revalidateDomains();
                }
                return processed;
            }
            catch (error) {
                try {
                    onError({ code: safeCode(error, 'worker_error') });
                }
                catch { /* observers must not crash the worker */ }
                return 0;
            }
        })();
        const processed = await inFlight;
        inFlight = null;
        if (!stopped && !store.closed)
            timer = setTimeout(tick, processed === 50 ? 0 : pollIntervalMs);
    };
    store.workers.add(worker);
    tick();
    return worker;
}
export function queueStats(store, { apiKey } = {}) {
    assertOpen(store);
    const owner = authenticate(store, apiKey, 'read');
    if (!owner)
        throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    return Object.fromEntries(store.db.prepare('SELECT status,count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? GROUP BY status')
        .all(owner.tenant_id, owner.project_id).map((row) => [row.status, row.count]));
}
