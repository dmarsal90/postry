// SQLite: SMTP delivery, its outcome and delivery reports.
import { recipientsOf } from '../rules.js';
import { createHash } from 'node:crypto';
import { attemptDelivery, deliveryRetryDelay, retriesExhausted, finalStatus, validateResolution, recipientCounts, statusAfterReport, messageReference, matchesReference, DSN_OUTCOMES, DEFAULT_MAX_ATTEMPTS } from '../delivery.js';
import { now, json, assertOpen, recordEvent, authenticate } from './context.js';
import { connectionDelivery } from '../connections.js';
import { environment } from './connections.js';
import { suppress, suppressedAmong } from './suppressions.js';
export async function deliverNext(store, options = {}) {
    assertOpen(store);
    if (!store.smtpTransport && !store.providerSending)
        throw new Error('smtpTransport or providerSending must be configured to deliver messages');
    const job = store.claimJob(options);
    if (!job)
        return null;
    const via = job.message.via;
    // Without SMTP, only mail for a connected account leaves; the rest is captured as usual.
    if (!via && !store.smtpTransport)
        return { id: job.messageId, status: store.completeJob({ jobId: job.id, workerId: job.workerId }) ? 'captured_local' : 'lease_lost' };
    const leaseMs = options.leaseMs ?? 30_000;
    const leaseHeartbeat = setInterval(() => {
        try {
            store.db.prepare("UPDATE jobs SET lease_expires_at=? WHERE id=? AND status='processing' AND lease_owner=?")
                .run(new Date(Date.now() + leaseMs).toISOString(), job.id, job.workerId);
        }
        catch { /* shutdown owns an in-flight lease until delivery settles */ }
    }, Math.max(10, Math.floor(leaseMs / 3)));
    leaseHeartbeat.unref?.();
    const scope = [job.tenantId, job.projectId, job.messageId];
    const event = (type, data) => recordEvent(store, { tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId,
        type, data: { messageId: job.messageId, ...data } });
    const setRecipient = (recipient, status, code = null, attempted = 1) => store.db.prepare(`UPDATE delivery_recipients SET status=?,response_code=?,attempts=attempts+?,updated_at=?
    WHERE tenant_id=? AND project_id=? AND message_id=? AND recipient=?`).run(status, code, attempted, now(), ...scope, recipient);
    try {
        for (const recipient of recipientsOf(job.message)) {
            store.db.prepare(`INSERT OR IGNORE INTO delivery_recipients(tenant_id,project_id,message_id,recipient,status,response_code,attempts,updated_at)
        VALUES(?,?,?,?,'queued',NULL,0,?)`).run(...scope, recipient, now());
        }
        // A row still marked sending belongs to a worker that died mid-transmission: never resend it blindly.
        const interrupted = store.db.prepare("UPDATE delivery_recipients SET status='delivery_uncertain',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='sending'")
            .run(now(), ...scope);
        if (interrupted.changes)
            event('delivery.uncertain', { reason: 'worker_interrupted' });
        const queued = store.db.prepare("SELECT recipient FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued' ORDER BY recipient")
            .all(...scope).map((row) => row.recipient);
        // Suppressed after the message was submitted: never contacted.
        const suppressed = new Set(suppressedAmong(store, job, queued));
        for (const recipient of suppressed) {
            setRecipient(recipient, 'bounced', null, 0);
            event('delivery.suppressed', { recipient });
        }
        const recipients = queued.filter((recipient) => !suppressed.has(recipient));
        const outcome = await attemptDelivery({
            transport: store.smtpTransport, message: job.message, policies: policyCache(store),
            ...(via ? await connectionDelivery(environment(store), job, via) : {}),
            messageId: job.messageId, reference: messageReference(store.dsnSecret, job.messageId), recipients,
            markSending: (list) => { for (const recipient of list)
                setRecipient(recipient, 'sending', null, 0); },
            markAccepted: (recipient) => { setRecipient(recipient, 'accepted', 250); event('delivery.accepted', { recipient, responseCode: 250 }); },
        });
        for (const item of outcome.rejected) {
            setRecipient(item.recipient, item.permanent ? 'bounced' : 'queued', item.code);
            event(item.permanent ? 'delivery.bounced' : 'delivery.deferred', { recipient: item.recipient, responseCode: item.code });
        }
        for (const recipient of outcome.uncertain) {
            setRecipient(recipient, 'delivery_uncertain');
            event('delivery.uncertain', { recipient });
        }
        for (const recipient of outcome.hardBounces)
            suppress(store, job, recipient, 'hard_bounce');
        return settleDelivery(store, job, outcome);
    }
    finally {
        clearInterval(leaseHeartbeat);
    }
}
// Public DNS data, shared by every tenant.
function policyCache(store) {
    return {
        load: (domain) => {
            const row = store.db.prepare('SELECT policy_id,mode,mx_json,max_age,fetched_at FROM mta_sts_policies WHERE domain=?').get(domain);
            return row ? { id: row.policy_id, mode: row.mode, mx: JSON.parse(row.mx_json), maxAge: row.max_age, fetchedAt: row.fetched_at } : null;
        },
        save: (domain, { id, mode, mx, maxAge, fetchedAt }) => store.db.prepare('INSERT OR REPLACE INTO mta_sts_policies(domain,policy_id,mode,mx_json,max_age,fetched_at) VALUES (?,?,?,?,?,?)')
            .run(domain, id, mode, JSON.stringify(mx), maxAge, fetchedAt),
    };
}
export function recipientRows(store, scope) {
    return store.db.prepare('SELECT status,count(*) AS count FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? GROUP BY status').all(...scope);
}
export function settleDelivery(store, job, { accepted, rejected, errorCode, retryAfterMs = 0 }) {
    const scope = [job.tenantId, job.projectId, job.messageId];
    const result = (status) => ({ id: job.messageId, status, accepted, rejected, ...(errorCode ? { errorCode } : {}) });
    const current = now();
    const created = store.db.prepare("SELECT created_at FROM jobs WHERE id=? AND status='processing' AND lease_owner=? AND lease_expires_at>?").get(job.id, job.workerId, current);
    if (!created)
        return result('lease_lost');
    let counts = recipientCounts(recipientRows(store, scope));
    if (counts.queued) {
        const exhausted = retriesExhausted({ attempts: job.attempts, createdAt: created.created_at,
            maxAttempts: store.smtpTransport?.maxAttempts ?? DEFAULT_MAX_ATTEMPTS, retryWindowMs: store.retryWindowMs });
        if (!exhausted) {
            store.db.prepare("UPDATE jobs SET status='queued',available_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=? WHERE id=? AND lease_owner=?")
                .run(new Date(Date.now() + Math.max(retryAfterMs, deliveryRetryDelay(store.smtpTransport ?? {}, job.attempts))).toISOString(), 'smtp_delivery_failure', job.id, job.workerId);
            store.db.prepare("UPDATE messages SET status='queued' WHERE id=? AND tenant_id=? AND project_id=?").run(job.messageId, job.tenantId, job.projectId);
            return result('queued');
        }
        store.db.prepare("UPDATE delivery_recipients SET status='bounced',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued'").run(current, ...scope);
        counts = recipientCounts(recipientRows(store, scope));
    }
    const status = finalStatus(counts);
    if (status !== 'delivery_uncertain' && counts.accepted) {
        return result(store.completeJob({ jobId: job.id, workerId: job.workerId, deliveryStatus: status }) ? status : 'lease_lost');
    }
    const uncertain = status === 'delivery_uncertain';
    store.db.exec('BEGIN IMMEDIATE');
    try {
        store.db.prepare('UPDATE jobs SET status=?,completed_at=?,lease_owner=NULL,lease_expires_at=NULL,last_error_code=? WHERE id=? AND lease_owner=?')
            .run(uncertain ? 'delivery_uncertain' : 'failed', current, uncertain ? 'smtp_delivery_uncertain' : 'smtp_permanent_failure', job.id, job.workerId);
        store.db.prepare('UPDATE messages SET status=? WHERE id=? AND tenant_id=? AND project_id=?').run(status, job.messageId, job.tenantId, job.projectId);
        recordEvent(store, { tenantId: job.tenantId, projectId: job.projectId, messageId: job.messageId,
            type: `message.${status}`, data: { messageId: job.messageId, status, ...(errorCode ? { code: errorCode } : {}) } });
        store.db.exec('COMMIT');
    }
    catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
    return result(status);
}
// Operator decision for a delivery whose outcome the peer never confirmed.
export function resolveDelivery(store, { apiKey, id, action } = {}) {
    assertOpen(store);
    const owner = authenticate(store, apiKey, 'send');
    if (!owner)
        throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
    const target = validateResolution(action);
    const scope = [owner.tenant_id, owner.project_id, String(id)];
    store.db.exec('BEGIN IMMEDIATE');
    try {
        const message = store.db.prepare('SELECT status FROM messages WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
        if (!message)
            throw Object.assign(new Error('message not found'), { statusCode: 404 });
        if (message.status !== 'delivery_uncertain')
            throw Object.assign(new Error('message has no uncertain delivery'), { statusCode: 409 });
        store.db.prepare("UPDATE delivery_recipients SET status=?,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='delivery_uncertain'")
            .run(target, now(), ...scope);
        const status = action === 'retry' ? 'queued' : finalStatus(recipientCounts(recipientRows(store, scope)));
        if (action === 'retry') {
            store.db.prepare("UPDATE jobs SET status='queued',attempts=0,created_at=?,available_at=?,completed_at=NULL,last_error_code=NULL WHERE tenant_id=? AND project_id=? AND message_id=?")
                .run(now(), now(), ...scope);
        }
        else {
            store.db.prepare("UPDATE jobs SET status='completed_remote_delivery',completed_at=?,last_error_code=NULL WHERE tenant_id=? AND project_id=? AND message_id=?").run(now(), ...scope);
        }
        store.db.prepare('UPDATE messages SET status=? WHERE tenant_id=? AND project_id=? AND id=?').run(status, ...scope);
        recordEvent(store, { tenantId: owner.tenant_id, projectId: owner.project_id, messageId: String(id), type: 'delivery.resolved', data: { messageId: String(id), action, status } });
        store.db.exec('COMMIT');
        return { id: String(id), status };
    }
    catch (error) {
        store.db.exec('ROLLBACK');
        throw error;
    }
}
export function applyDsn(store, report, tenantId, projectId) {
    if (!report || !matchesReference(store.dsnSecret, report))
        return;
    const scope = [tenantId, projectId, report.messageId];
    const known = store.db.prepare('SELECT 1 FROM delivery_recipients WHERE tenant_id=? AND project_id=? AND message_id=? AND lower(recipient)=?').get(...scope, report.recipient);
    const outcome = DSN_OUTCOMES[report.action];
    if (!known || !outcome)
        return;
    const inserted = store.db.prepare('INSERT OR IGNORE INTO dsn_reports(report_hash,tenant_id,project_id,message_id,recipient,action,created_at) VALUES(?,?,?,?,?,?,?)')
        .run(createHash('sha256').update(json([tenantId, projectId, report])).digest('hex'), ...scope, report.recipient, report.action, now());
    if (inserted.changes !== 1)
        return;
    if (report.action === 'failed' && report.status?.startsWith('5.1.'))
        suppress(store, { tenantId, projectId }, report.recipient, 'hard_bounce');
    if (outcome.recipient) {
        store.db.prepare('UPDATE delivery_recipients SET status=?,response_code=?,updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND lower(recipient)=?')
            .run(outcome.recipient, report.responseCode, now(), ...scope, report.recipient);
        const status = statusAfterReport(report.action, recipientRows(store, scope));
        if (status)
            store.db.prepare('UPDATE messages SET status=? WHERE tenant_id=? AND project_id=? AND id=?').run(status, ...scope);
    }
    recordEvent(store, { tenantId, projectId, messageId: report.messageId, type: outcome.event,
        data: { messageId: report.messageId, recipient: report.recipient, responseCode: report.responseCode, dsnStatus: report.status } });
}
