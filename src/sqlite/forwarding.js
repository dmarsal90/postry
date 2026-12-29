// SQLite: forwarding addresses, their confirmation and the queue of mail waiting to be passed on.
import { randomUUID } from 'node:crypto';
import { httpError } from '../rules.js';
import { codeDigest, codeMatches, composeAutomaticForward, confirmation, CONFIRM_MS, CONFIRMATIONS_PER_DAY, destinationOf, localDestination, MAX_ATTEMPTS, MAX_CODE_ATTEMPTS, MAX_PER_HOUR, MAX_PER_MAILBOX, newCode } from '../forwarding-rules.js';
import { encryptionContext } from '../vault.js';
import { assertOpen, assertRoom, deleteOne, now, recordEvent, requireOwner, transaction } from './context.js';
import { resolveRecipient } from './routing.js';
import { sendFrom } from './messages.js';
const VIEW = 'id,mailbox_id AS mailboxId,address,confirmed_at AS confirmedAt,created_at AS createdAt';
const view = ({ confirmedAt, ...row }) => ({ ...row, confirmed: confirmedAt !== null });
export async function createForwarding(store, { apiKey, mailboxId, address }) {
    const owner = requireOwner(store, apiKey, 'manage');
    const destination = destinationOf(address);
    const code = newCode();
    const id = randomUUID();
    const mailbox = transaction(store, () => {
        const found = store.db.prepare('SELECT address FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(String(mailboxId), owner.tenant_id, owner.project_id);
        if (!found)
            throw httpError('mailbox not found', 404);
        if (resolveRecipient(store, destination))
            throw localDestination();
        // An unconfirmed request is replaced, so a lost code can be asked for again.
        store.db.prepare('DELETE FROM forwardings WHERE mailbox_id=? AND address=? AND confirmed_at IS NULL').run(mailboxId, destination);
        if (store.db.prepare('SELECT 1 FROM forwardings WHERE mailbox_id=? AND address=?').get(mailboxId, destination))
            throw httpError('the mailbox already forwards to this address', 409);
        if (store.db.prepare('SELECT count(*) AS count FROM forwardings WHERE mailbox_id=?').get(mailboxId).count >= MAX_PER_MAILBOX)
            throw httpError('forwarding limit reached for this mailbox', 429);
        assertRoom(store, 'forwardings', 'forwardings', owner);
        store.db.prepare('INSERT INTO forwardings(id,tenant_id,project_id,mailbox_id,address,code_digest,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?)')
            .run(id, owner.tenant_id, owner.project_id, mailboxId, destination, codeDigest(code), new Date(Date.now() + CONFIRM_MS).toISOString(), now());
        return found.address;
    });
    try {
        sendConfirmation(store, owner, mailbox, destination, code);
    }
    catch (error) {
        store.db.prepare('DELETE FROM forwardings WHERE id=?').run(id);
        throw error;
    }
    return { id, mailboxId, address: destination, confirmed: false };
}
function sendConfirmation(store, owner, mailbox, destination, code) {
    const day = now().slice(0, 10);
    for (let attempt = 1; attempt <= CONFIRMATIONS_PER_DAY; attempt += 1) {
        try {
            sendFrom(store, owner, confirmation(mailbox, destination, code, attempt, day));
            return;
        }
        catch (error) {
            if (error.statusCode !== 409)
                throw error;
        }
    }
    throw httpError('this address has already been asked today', 429);
}
export function confirmForwarding(store, { apiKey, id, code }) {
    const owner = requireOwner(store, apiKey, 'manage');
    const outcome = transaction(store, () => {
        const row = store.db.prepare('SELECT code_digest,attempts,expires_at FROM forwardings WHERE id=? AND tenant_id=? AND project_id=? AND confirmed_at IS NULL').get(String(id), owner.tenant_id, owner.project_id);
        if (!row)
            return 'missing';
        if (row.attempts >= MAX_CODE_ATTEMPTS || row.expires_at <= now())
            return 'dead';
        // Returned rather than thrown, so that the failed attempt stays counted.
        if (!codeMatches(code, row.code_digest)) {
            store.db.prepare('UPDATE forwardings SET attempts=attempts+1 WHERE id=?').run(String(id));
            return 'wrong';
        }
        store.db.prepare('UPDATE forwardings SET confirmed_at=?,code_digest=NULL WHERE id=?').run(now(), String(id));
        return 'ok';
    });
    if (outcome === 'missing')
        throw httpError('forwarding not found', 404);
    if (outcome === 'dead')
        throw httpError('the code has expired or was tried too often; create the forwarding again', 429);
    if (outcome === 'wrong')
        throw httpError('the code is wrong');
    return { id: String(id), confirmed: true };
}
export function listForwardings(store, { apiKey } = {}) {
    const owner = requireOwner(store, apiKey, 'read');
    return store.db.prepare(`SELECT ${VIEW} FROM forwardings WHERE tenant_id=? AND project_id=? ORDER BY created_at,rowid`).all(owner.tenant_id, owner.project_id).map(view);
}
export function deleteForwarding(store, { apiKey, id }) {
    return deleteOne(store, apiKey, 'manage', 'DELETE FROM forwardings WHERE tenant_id=? AND project_id=? AND id=?', id, 'forwarding');
}
// Inside the transaction that stores the message. Bounces (no envelope sender) and held mail are never passed on.
export function queueForwards(store, { tenantId, projectId }, mailboxId, inboundId, envelopeFrom, status) {
    if (!envelopeFrom || status === 'quarantined')
        return;
    const since = new Date(Date.now() - 3_600_000).toISOString();
    store.db.prepare(`INSERT INTO forward_jobs(inbound_id,forwarding_id,tenant_id,project_id,state,attempts,available_at,created_at)
    SELECT ?,f.id,f.tenant_id,f.project_id,'pending',0,?,? FROM forwardings f WHERE f.tenant_id=? AND f.project_id=? AND f.mailbox_id=? AND f.confirmed_at IS NOT NULL
      AND (SELECT count(*) FROM forward_jobs j WHERE j.forwarding_id=f.id AND j.created_at>?)<?`)
        .run(inboundId, now(), now(), tenantId, projectId, mailboxId, since, MAX_PER_HOUR);
}
export async function forwardPending(store, { limit = 20 } = {}) {
    assertOpen(store);
    const jobs = store.db.prepare(`SELECT j.inbound_id,j.forwarding_id,j.tenant_id,j.project_id,j.attempts,f.address,m.address AS mailbox,i.raw_mime,i.status
    FROM forward_jobs j JOIN forwardings f ON f.id=j.forwarding_id JOIN inbound_messages i ON i.id=j.inbound_id JOIN mailboxes m ON m.id=i.mailbox_id
    WHERE j.state='pending' AND j.available_at<=? ORDER BY j.created_at,j.rowid LIMIT ?`).all(now(), limit);
    let sent = 0;
    for (const job of jobs) {
        const owner = { id: 'forwarding', tenant_id: job.tenant_id, project_id: job.project_id, scopes: 'send', restrictions_json: '{}' };
        const finish = (state, attempts) => store.db.prepare('UPDATE forward_jobs SET state=?,attempts=?,available_at=? WHERE inbound_id=? AND forwarding_id=?')
            .run(state, attempts, new Date(Date.now() + attempts * 60_000).toISOString(), job.inbound_id, job.forwarding_id);
        try {
            const raw = store.vault.openBytes(job.raw_mime, encryptionContext('inbound_messages', job.inbound_id, 'raw_mime', job.tenant_id, job.project_id));
            const message = await composeAutomaticForward({ raw, status: job.status, mailboxAddress: job.mailbox }, job.address, `fwd:${job.inbound_id}:${job.forwarding_id}`);
            if (message) {
                sendFrom(store, owner, message);
                sent += 1;
            }
            finish(message ? 'done' : 'skipped', job.attempts);
        }
        catch {
            const attempts = job.attempts + 1;
            finish(attempts >= MAX_ATTEMPTS ? 'failed' : 'pending', attempts);
            if (attempts >= MAX_ATTEMPTS)
                recordEvent(store, { tenantId: job.tenant_id, projectId: job.project_id, type: 'forwarding.failed', data: { forwardingId: job.forwarding_id, inboundId: job.inbound_id } });
        }
    }
    return sent;
}
