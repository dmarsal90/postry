// SQLite: drafts and templates.
import { randomUUID } from 'node:crypto';
import { assertVariables, httpError, payloadHash, renderTemplate as applyTemplate, validateDraft, validateIdempotencyKey, validateLimit, validateMessage, validateTemplate } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, DraftInput, Keyed, Paging, RenderInput, SendDraftInput, TemplateInput } from '../../types/common.js';
import type { KeyRow } from './context.js';
import { now, json, badRequest, page, assertOpen, requireVerifiedDomain, authenticate, assertRoom, requireOwner, openBodies, deleteOne } from './context.js';
import type { Postry } from '../index.js';

export function deleteDraft(store: Postry, { apiKey, id }: Partial<ById> = {}) {
  return deleteOne(store, apiKey, 'send', 'DELETE FROM drafts WHERE tenant_id=? AND project_id=? AND id=?', id, 'draft');
}

export function deleteTemplate(store: Postry, { apiKey, name }: Partial<Keyed & { name: string }> = {}) {
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM templates WHERE tenant_id=? AND project_id=? AND name=?', name, 'template');
}

export function saveDraft(store: Postry, input: DraftInput) {
  assertOpen(store);
  const owner = requireOwner(store, input?.apiKey, 'send');
  const { from, to, subject, text, html } = validateDraft(input ?? {});
  const id = input.id ?? randomUUID();
  const seal = (value: string, column: string) => store.vault.seal(value, encryptionContext('drafts', id, column, owner.tenant_id, owner.project_id));
  const existing = store.db.prepare('SELECT id FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').get(id, owner.tenant_id, owner.project_id);
  if (!existing && input.id) throw httpError('draft not found', 404);
  const timestamp = now();
  if (existing) {
    store.db.prepare('UPDATE drafts SET from_address=?,to_json=?,subject=?,text_body=?,html_body=?,updated_at=? WHERE id=? AND tenant_id=? AND project_id=?')
      .run(from, json(to), subject, seal(text, 'text_body'), seal(html, 'html_body'), timestamp, id, owner.tenant_id, owner.project_id);
  } else {
    assertRoom(store, 'drafts', 'drafts', owner);
    store.db.prepare('INSERT INTO drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
      .run(id, owner.tenant_id, owner.project_id, from, json(to), subject, seal(text, 'text_body'), seal(html, 'html_body'), timestamp, timestamp);
  }
  return readDraft(store, owner, id);
}

export function readDraft(store: Postry, owner: KeyRow, id: string): any {
  const row = store.db.prepare('SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM drafts WHERE id=? AND tenant_id=? AND project_id=?')
    .get(id, owner.tenant_id, owner.project_id);
  if (!row) throw httpError('draft not found', 404);
  return { ...openBodies(store, row, 'drafts', row.id, owner.tenant_id, owner.project_id), to: JSON.parse(row.to) };
}

export function listDrafts(store: Postry, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const cursor = page(before, beforeId, 'updated_at');
  const owner = authenticate(store, apiKey, 'read');
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  validateLimit(limit);
  return store.db.prepare(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM drafts WHERE tenant_id=? AND project_id=? ${cursor.sql} ${cursor.order} LIMIT ?`)
    .all(owner.tenant_id, owner.project_id, ...cursor.args, limit).map((row) => ({ ...openBodies(store, row, 'drafts', row.id, owner.tenant_id, owner.project_id), to: JSON.parse(row.to) }));
}

export function getDraft(store: Postry, { apiKey, id }: ById) {
  return readDraft(store, requireOwner(store, apiKey, 'read'), String(id));
}

export function sendDraft(store: Postry, { apiKey, id, idempotencyKey }: SendDraftInput) {
  assertOpen(store);
  const owner = authenticate(store, apiKey, 'send');
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  validateIdempotencyKey(idempotencyKey);
  store.db.exec('BEGIN IMMEDIATE');
  try {
    const prior = store.db.prepare(`SELECT s.message_id AS id,m.status FROM draft_sends s
      JOIN messages m ON m.id=s.message_id AND m.tenant_id=s.tenant_id AND m.project_id=s.project_id
      WHERE s.tenant_id=? AND s.project_id=? AND s.draft_id=?`).get(owner.tenant_id, owner.project_id, id);
    if (prior) {
      store.db.exec('COMMIT');
      return { id: prior.id, status: prior.status, duplicate: true };
    }
    const draft = store.db.prepare(`SELECT from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
      FROM drafts WHERE id=? AND tenant_id=? AND project_id=?`).get(id, owner.tenant_id, owner.project_id);
    if (!draft) throw Object.assign(new Error('draft not found'), { statusCode: 404 });
    Object.assign(draft, openBodies(store, draft, 'drafts', id, owner.tenant_id, owner.project_id));
    draft.to = JSON.parse(draft.to);
    if (!draft.to.length || (!draft.text && !draft.html)) throw badRequest('draft requires recipients and a message body before sending');
    const message = validateMessage(draft);
    requireVerifiedDomain(store, owner, message.from, 'sender');
    const hash = payloadHash(message);
    if (idempotencyKey) {
      const existing = store.db.prepare('SELECT id,status,payload_hash FROM messages WHERE tenant_id=? AND project_id=? AND idempotency_key=?')
        .get(owner.tenant_id, owner.project_id, idempotencyKey);
      if (existing) {
        if (existing.payload_hash !== hash) throw httpError('idempotency key was already used with a different payload', 409);
        store.db.prepare('INSERT INTO draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key,created_at) VALUES(?,?,?,?,?,?)')
          .run(owner.tenant_id, owner.project_id, id, existing.id, idempotencyKey, now());
        store.db.prepare('DELETE FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').run(id, owner.tenant_id, owner.project_id);
        store.db.exec('COMMIT');
        return { id: existing.id, status: existing.status, duplicate: true };
      }
    }
    const pending = store.db.prepare("SELECT count(*) AS count FROM jobs WHERE tenant_id=? AND project_id=? AND status IN ('queued','processing')")
      .get(owner.tenant_id, owner.project_id).count;
    if (pending >= store.maxPendingJobs) throw Object.assign(new Error('local queue is full'), { statusCode: 503 });
    const messageId = randomUUID();
    const createdAt = now();
    store.db.prepare(`INSERT INTO messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash,created_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`).run(messageId, owner.tenant_id, owner.project_id, message.from, json(message.to), message.subject,
      store.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenant_id, owner.project_id)),
      store.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenant_id, owner.project_id)), 'queued', idempotencyKey ?? null, hash, createdAt);
    store.db.prepare(`INSERT INTO jobs(id,tenant_id,project_id,message_id,status,created_at,available_at,attempts,completed_at)
      VALUES(?,?,?,?,?,?,?,?,?)`).run(randomUUID(), owner.tenant_id, owner.project_id, messageId, 'queued', createdAt, createdAt, 0, null);
    store.db.prepare('INSERT INTO draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key,created_at) VALUES(?,?,?,?,?,?)')
      .run(owner.tenant_id, owner.project_id, id, messageId, idempotencyKey ?? null, createdAt);
    const removed = store.db.prepare('DELETE FROM drafts WHERE id=? AND tenant_id=? AND project_id=?').run(id, owner.tenant_id, owner.project_id);
    if (removed.changes !== 1) throw new Error('draft changed while it was being sent');
    store.db.exec('COMMIT');
    return { id: messageId, status: 'queued', duplicate: false };
  } catch (error: any) {
    store.db.exec('ROLLBACK');
    throw error;
  }
}

export function saveTemplate(store: Postry, input: TemplateInput) {
  assertOpen(store);
  const owner = requireOwner(store, input?.apiKey, 'manage');
  const { name, subject, text, html } = validateTemplate(input);
  const existing = store.db.prepare('SELECT id FROM templates WHERE tenant_id=? AND project_id=? AND name=?').get(owner.tenant_id, owner.project_id, name);
  if (!existing) assertRoom(store, 'templates', 'templates', owner);
  const templateId = existing?.id ?? randomUUID();
  const seal = (value: string, column: string) => store.vault.seal(value, encryptionContext('templates', templateId, column, owner.tenant_id, owner.project_id));
  const timestamp = now();
  store.db.prepare(`INSERT INTO templates(id,tenant_id,project_id,name,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)
    ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,text_body=excluded.text_body,html_body=excluded.html_body,updated_at=excluded.updated_at`)
    .run(templateId, owner.tenant_id, owner.project_id, name, subject, seal(text, 'text_body'), seal(html, 'html_body'), timestamp, timestamp);
  return openBodies(store, store.db.prepare('SELECT id,name,subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
    .get(owner.tenant_id, owner.project_id, name), 'templates', templateId, owner.tenant_id, owner.project_id);
}

export function renderTemplate(store: Postry, { apiKey, name, variables = {} }: RenderInput) {
  const owner = requireOwner(store, apiKey, 'send');
  assertVariables(variables);
  const stored = store.db.prepare('SELECT id,subject,text_body AS text,html_body AS html FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
    .get(owner.tenant_id, owner.project_id, name);
  if (!stored) throw httpError('template not found', 404);
  return applyTemplate(openBodies(store, stored, 'templates', stored.id, owner.tenant_id, owner.project_id), variables);
}
