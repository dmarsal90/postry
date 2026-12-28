// SQLite: submitting and reading outbound mail.
import { randomUUID } from 'node:crypto';
import { envelopeOf, withEnvelope, httpError, payloadHash, validateIdempotencyKey, validateLimit, validateMessage } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, Paging, SendInput } from '../../types/common.js';
import { now, json, page, assertOpen, requireVerifiedDomain, authenticate, requireOwner, openBodies } from './context.js';
import type { MessageContent } from '../rules.js';
import type { KeyRow } from './context.js';
import type { Postry } from '../index.js';

export function getMessage(store: Postry, { apiKey, id }: ById) {
  const owner = requireOwner(store, apiKey, 'read');
  const row = store.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,extra_json AS extra,status,created_at AS createdAt FROM messages WHERE id=? AND tenant_id=? AND project_id=?')
    .get(String(id), owner.tenant_id, owner.project_id);
  if (!row) throw httpError('message not found', 404);
  return withEnvelope({ ...openBodies(store, row, 'messages', row.id, owner.tenant_id, owner.project_id), to: JSON.parse(row.to) });
}

export function send(store: Postry, input: SendInput) {
  assertOpen(store);
  const owner = authenticate(store, input?.apiKey, 'send');
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  const message = validateMessage(input);
  const idempotencyKey = validateIdempotencyKey(input.idempotencyKey);
  requireVerifiedDomain(store, owner, message.from, 'sender');
  const hash = payloadHash(message);
  const id = randomUUID();
  store.db.exec('BEGIN IMMEDIATE');
  try {
    const existing = idempotencyKey && store.db.prepare('SELECT id,payload_hash,status FROM messages WHERE tenant_id=? AND project_id=? AND idempotency_key=?')
      .get(owner.tenant_id, owner.project_id, idempotencyKey);
    if (existing) {
      if (existing.payload_hash !== hash) throw Object.assign(new Error('idempotency key was already used with a different payload'), { statusCode: 409 });
      store.db.exec('COMMIT');
      return { id: existing.id, status: existing.status, duplicate: true };
    }
    queueMessage(store, owner, id, message, idempotencyKey, hash, now());
    store.db.exec('COMMIT');
  } catch (error: any) {
    store.db.exec('ROLLBACK');
    throw error;
  }
  return { id, status: 'queued', duplicate: false };
}

// Inside the caller's transaction: the quota check, the stored message and its job.
export function queueMessage(store: Postry, owner: KeyRow, messageId: string, message: MessageContent, idempotencyKey: string | null, hash: string, createdAt: string): void {
  const pending = store.db.prepare("SELECT count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? AND status IN ('queued','processing')")
    .get(owner.tenant_id, owner.project_id).count;
  if (pending >= store.maxPendingJobs) throw httpError('local queue is full', 503);
  store.db.prepare(`INSERT INTO messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,created_at,extra_json)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(messageId, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject,
    store.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenant_id, owner.project_id)),
    store.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenant_id, owner.project_id)), 'queued', idempotencyKey, hash, createdAt, json(envelopeOf(message)));
  store.db.prepare(`INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,attempts,completed_at)
    VALUES(?,?,?,?,?,?,?,?,?)`).run(randomUUID(), owner.tenant_id, owner.project_id, messageId, 'queued', createdAt, createdAt, 0, null);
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
