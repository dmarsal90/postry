// SQLite: submitting and reading outbound mail.
import { scopedKey } from '../access.js';
import { randomUUID } from 'node:crypto';
import { recipientsOf, suppressedError, dueAt, envelopeOf, withEnvelope, httpError, payloadHash, validateIdempotencyKey, validateLimit, validateMessage } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, Paging, SendInput } from '../../types/common.js';
import { now, json, page, assertOpen, requireVerifiedDomain, authenticate, requireOwner, openBodies, transaction, recordEvent, senderRoute, restrictionsOf } from './context.js';
import { requireAllowedSender } from '../access.js';
import type { MessageContent } from '../rules.js';
import type { KeyRow } from './context.js';
import { storeAttachments } from './attachments.js';
import { suppressedAmong } from './suppressions.js';
import { withholdCode } from '../forwarding-rules.js';
import type { Postry } from '../index.js';

export function getMessage(store: Postry, { apiKey, id }: ById) {
  const owner = requireOwner(store, apiKey, 'read');
  const row = store.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,extra_json AS extra,status,created_at AS createdAt,idempotency_key AS key FROM messages WHERE id=? AND tenant_id=? AND project_id=?')
    .get(String(id), owner.tenant_id, owner.project_id);
  if (!row) throw httpError('message not found', 404);
  const { key, ...message } = row;
  return withholdCode(key, withEnvelope({ ...openBodies(store, message, 'messages', row.id, owner.tenant_id, owner.project_id), to: JSON.parse(row.to) }));
}

export function send(store: Postry, input: SendInput) {
  assertOpen(store);
  const owner = authenticate(store, input?.apiKey, 'send', true);
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  return sendFrom(store, owner, input);
}

// The send itself, for callers that already know who is sending: the API and the forwarding worker.
export function sendFrom(store: Postry, owner: KeyRow, input: Omit<SendInput, 'apiKey'>) {
  const message = validateMessage(input);
  const idempotencyKey = scopedKey(owner.member, validateIdempotencyKey(input.idempotencyKey));
  requireVerifiedDomain(store, owner, message.from, 'sender');
  const hash = payloadHash(message);
  const id = randomUUID();
  let status: string;
  store.db.exec('BEGIN IMMEDIATE');
  try {
    const existing = idempotencyKey && store.db.prepare('SELECT id,payload_hash,status FROM messages WHERE tenant_id=? AND project_id=? AND idempotency_key=?')
      .get(owner.tenant_id, owner.project_id, idempotencyKey);
    if (existing) {
      if (existing.payload_hash !== hash) throw Object.assign(new Error('idempotency key was already used with a different payload'), { statusCode: 409 });
      store.db.exec('COMMIT');
      return { id: existing.id, status: existing.status, duplicate: true };
    }
    status = queueMessage(store, owner, id, message, idempotencyKey, hash, now());
    store.db.exec('COMMIT');
  } catch (error: any) {
    store.db.exec('ROLLBACK');
    throw error;
  }
  return { id, status, duplicate: false };
}

// Inside the caller's transaction: the quota check, the stored message and its job.
export function queueMessage(store: Postry, owner: KeyRow, messageId: string, message: MessageContent, idempotencyKey: string | null, hash: string, createdAt: string): string {
  const blocked = suppressedAmong(store, { tenantId: owner.tenant_id, projectId: owner.project_id }, recipientsOf(message));
  if (blocked.length) throw suppressedError(blocked);
  const via = senderRoute(store, owner, message.from);
  // Over SMTP bcc stays in the envelope; the provider APIs read recipients from the headers.
  if (via && via.provider !== 'smtp' && message.bcc?.length) throw httpError('bcc is not supported through a connected account');
  const due = dueAt(message);
  const status = due ? 'scheduled' : 'queued';
  const pending = store.db.prepare("SELECT count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? AND status IN ('queued','processing')")
    .get(owner.tenant_id, owner.project_id).count;
  if (pending >= store.maxPendingJobs) throw httpError('local queue is full', 503);
  store.db.prepare(`INSERT INTO messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,created_at,extra_json)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(messageId, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject,
    store.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenant_id, owner.project_id)),
    store.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenant_id, owner.project_id)), status, idempotencyKey, hash, createdAt, json({ ...envelopeOf(message), ...(via ? { via } : {}) }));
  if (message.attachments) storeAttachments(store, { tenantId: owner.tenant_id, projectId: owner.project_id }, messageId, message.attachments);
  store.db.prepare(`INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,attempts,completed_at)
    VALUES(?,?,?,?,?,?,?,?,?)`).run(randomUUID(), owner.tenant_id, owner.project_id, messageId, 'queued', due ?? createdAt, due ?? createdAt, 0, null);
  return status;
}

// Only a message no worker has started on can still be cancelled.
export function cancel(store: Postry, { apiKey, id }: ById) {
  assertOpen(store);
  const owner = requireOwner(store, apiKey, 'send');
  const scope = [owner.tenant_id, owner.project_id, String(id)];
  return transaction(store, () => {
    const message = store.db.prepare('SELECT status FROM messages WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
    if (!message) throw httpError('message not found', 404);
    if (message.status === 'cancelled') return { id: String(id), status: 'cancelled' };
    const stopped = store.db.prepare(`UPDATE jobs SET status='cancelled',completed_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='queued'
      AND NOT EXISTS (SELECT 1 FROM delivery_recipients r WHERE r.message_id=jobs.message_id)`).run(now(), ...scope);
    if (!stopped.changes) throw httpError('message can no longer be cancelled', 409);
    store.db.prepare("UPDATE messages SET status='cancelled' WHERE tenant_id=? AND project_id=? AND id=?").run(...scope);
    recordEvent(store, { tenantId: owner.tenant_id, projectId: owner.project_id, messageId: String(id), type: 'message.cancelled', data: { messageId: String(id) } });
    return { id: String(id), status: 'cancelled' };
  });
}

// Sends a failed message again, to the recipients that did not get it. An uncertain one goes through resolveDelivery.
export function replay(store: Postry, { apiKey, id }: ById) {
  assertOpen(store);
  const owner = requireOwner(store, apiKey, 'send');
  const scope = [owner.tenant_id, owner.project_id, String(id)];
  return transaction(store, () => {
    const message = store.db.prepare('SELECT status,from_address AS "from" FROM messages WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
    if (!message) throw httpError('message not found', 404);
    requireAllowedSender(restrictionsOf(owner), message.from);
    if (!['failed', 'bounced', 'partial_bounce'].includes(message.status)) throw httpError('only a failed or bounced message can be replayed', 409);
    const pending = store.db.prepare("SELECT count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? AND status IN ('queued','processing')").get(owner.tenant_id, owner.project_id).count;
    if (pending >= store.maxPendingJobs) throw httpError('local queue is full', 503);
    store.db.prepare("UPDATE delivery_recipients SET status='queued',updated_at=? WHERE tenant_id=? AND project_id=? AND message_id=? AND status='bounced'").run(now(), ...scope);
    store.db.prepare("UPDATE jobs SET status='queued',attempts=0,created_at=?,available_at=?,completed_at=NULL,last_error_code=NULL WHERE tenant_id=? AND project_id=? AND message_id=?")
      .run(now(), now(), ...scope);
    store.db.prepare("UPDATE messages SET status='queued' WHERE tenant_id=? AND project_id=? AND id=?").run(...scope);
    recordEvent(store, { tenantId: owner.tenant_id, projectId: owner.project_id, messageId: String(id), type: 'message.replayed', data: { messageId: String(id) } });
    return { id: String(id), status: 'queued' };
  });
}

export function listMessages(store: Postry, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  assertOpen(store);
  const cursor = page(before, beforeId, 'created_at');
  const owner = authenticate(store, apiKey, 'read');
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  validateLimit(limit);
  return store.db.prepare(`SELECT id,from_address AS "from",to_json AS "to",extra_json AS extra,subject,status,created_at AS createdAt FROM messages WHERE tenant_id=? AND project_id=? ${cursor.sql} ${cursor.order} LIMIT ?`)
    .all(owner.tenant_id, owner.project_id, ...cursor.args, limit).map((row) => withEnvelope({ ...row, to: JSON.parse(row.to) }));
}
