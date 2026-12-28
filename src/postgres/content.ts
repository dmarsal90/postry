// PostgreSQL: drafts and templates.
import { randomUUID } from 'node:crypto';
import { assertVariables, httpError, pageCursor, payloadHash, renderTemplate as applyTemplate, validateDraft, validateIdempotencyKey, validateLimit, validateMessage, validateTemplate } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, DraftInput, Keyed, Paging, RenderInput, SendDraftInput, TemplateInput } from '../../types/common.js';
import { timestamp, openBodies, requireOwner, transaction, assertRoom, deleteOne, requireVerifiedDomain } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export async function deleteDraft(store: PostgresStore, { apiKey, id }: Partial<ById> = {}) {
  return deleteOne(store, apiKey, 'send', 'DELETE FROM postry_drafts WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', id, 'draft');
}

export async function deleteTemplate(store: PostgresStore, { apiKey, name }: Partial<Keyed & { name: string }> = {}) {
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', name, 'template');
}

export async function saveDraft(store: PostgresStore, input: DraftInput) {
  const owner = await requireOwner(store, input?.apiKey, 'send');
  const { from, to, subject, text, html } = validateDraft(input ?? {});
  const id = String(input.id ?? randomUUID());
  const seal = (value: string, column: string) => store.vault.seal(value, encryptionContext('drafts', id, column, owner.tenantId, owner.projectId));
  const values = [id, owner.tenantId, owner.projectId, from, JSON.stringify(to), subject, seal(text, 'text_body'), seal(html, 'html_body')];
  const returning = 'RETURNING id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"';
  const result = await transaction(store, async (client) => {
    if (input.id) {
      return client.query(`UPDATE postry_drafts SET from_address=$4,to_json=$5::jsonb,subject=$6,text_body=$7,html_body=$8,updated_at=clock_timestamp()
        WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3 ${returning}`, values);
    }
    await assertRoom(store, client, 'postry_drafts', 'drafts', owner);
    return client.query(`INSERT INTO postry_drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body) VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8) ${returning}`, values);
  });
  if (!result.rowCount) throw httpError('draft not found', 404);
  return openBodies(store, result.rows[0], 'drafts', id, owner.tenantId, owner.projectId);
}

export async function getDraft(store: PostgresStore, { apiKey, id }: ById) {
  const owner = await requireOwner(store, apiKey, 'read');
  const result = await store.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,
    created_at AS "createdAt",updated_at AS "updatedAt" FROM postry_drafts WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3`, [String(id), owner.tenantId, owner.projectId]);
  if (!result.rowCount) throw httpError('draft not found', 404);
  return openBodies(store, result.rows[0], 'drafts', result.rows[0].id, owner.tenantId, owner.projectId);
}

export async function listDrafts(store: PostgresStore, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  validateLimit(limit);
  const { time, id } = pageCursor(before, beforeId);
  const result = await store.pool.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,
    created_at AS "createdAt",updated_at AS "updatedAt" FROM postry_drafts
    WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR updated_at<$4 OR (updated_at=$4 AND id::text COLLATE "C"<$5)) ORDER BY updated_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
  return result.rows.map((row) => openBodies(store, row, 'drafts', row.id, owner.tenantId, owner.projectId));
}

export async function sendDraft(store: PostgresStore, { apiKey, id, idempotencyKey }: SendDraftInput) {
  const owner = await requireOwner(store, apiKey, 'send');
  validateIdempotencyKey(idempotencyKey);
  const client = await store.pool.connect();
  let hash;
  try {
    await client.query('BEGIN');
    const draft = await client.query(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html
      FROM postry_drafts WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE`, [id, owner.tenantId, owner.projectId]);
    if (!draft.rowCount) {
      const previous = await client.query(`SELECT s.message_id AS id,m.status FROM postry_draft_sends s
        JOIN postry_messages m ON m.id=s.message_id AND m.tenant_id=s.tenant_id AND m.project_id=s.project_id
        WHERE s.draft_id::text=$1 AND s.tenant_id=$2 AND s.project_id=$3`, [id, owner.tenantId, owner.projectId]);
      if (!previous.rowCount) throw httpError('draft not found', 404);
      await client.query('COMMIT');
      return { id: previous.rows[0].id, status: previous.rows[0].status, duplicate: true };
    }
    const stored = openBodies(store, draft.rows[0], 'drafts', id, owner.tenantId, owner.projectId);
    if (!stored.to.length || (!stored.text && !stored.html)) throw httpError('draft requires recipients and a message body before sending');
    const message = { ...validateMessage(stored), idempotencyKey: idempotencyKey ?? null };
    hash = payloadHash(message);
    await requireVerifiedDomain(store, owner, message.from, 'sender', client);
    await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
    const pending = await client.query(`SELECT count(*)::integer AS count FROM postry_jobs
      WHERE tenant_id=$1 AND project_id=$2 AND status IN ('queued','processing')`, [owner.tenantId, owner.projectId]);
    if (pending.rows[0].count >= store.maxPendingJobs) throw httpError('PostgreSQL queue is full', 503);
    const messageId = randomUUID();
    const jobId = randomUUID();
    const eventId = randomUUID();
    await client.query(`INSERT INTO postry_messages(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,status,idempotency_key,payload_hash)
      VALUES($1,$2,$3,$4,$5::jsonb,$6,$7,$8,'queued',$9,$10)`,
    [messageId, owner.tenantId, owner.projectId, message.from, JSON.stringify(message.to), message.subject,
      store.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenantId, owner.projectId)),
      store.vault.seal(message.html, encryptionContext('messages', messageId, 'html_body', owner.tenantId, owner.projectId)), message.idempotencyKey, hash]);
    await client.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status)
      VALUES($1,$2,$3,$4::jsonb,'queued')`, [jobId, owner.tenantId, owner.projectId, JSON.stringify({ messageId })]);
    const event = { id: eventId, type: 'message.queued', createdAt: timestamp(), data: { messageId } };
    await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
      [eventId, owner.tenantId, owner.projectId, messageId, event.type, JSON.stringify(event)]);
    await client.query(`INSERT INTO postry_draft_sends(tenant_id,project_id,draft_id,message_id,idempotency_key)
      VALUES($1,$2,$3,$4,$5)`, [owner.tenantId, owner.projectId, id, messageId, message.idempotencyKey]);
    const removed = await client.query('DELETE FROM postry_drafts WHERE id=$1 AND tenant_id=$2 AND project_id=$3',
      [id, owner.tenantId, owner.projectId]);
    if (!removed.rowCount) throw new Error('draft changed while it was being sent');
    await client.query('COMMIT');
    return { id: messageId, status: 'queued', duplicate: false };
  } catch (error: any) {
    await client.query('ROLLBACK');
    if (error.code === '23505' && idempotencyKey) {
      const existing = await store.pool.query(`SELECT id,status,payload_hash AS "payloadHash" FROM postry_messages
        WHERE tenant_id=$1 AND project_id=$2 AND idempotency_key=$3`, [owner.tenantId, owner.projectId, idempotencyKey]);
      if (existing.rowCount && existing.rows[0].payloadHash === hash) {
        return { id: existing.rows[0].id, status: existing.rows[0].status, duplicate: true };
      }
      throw httpError('idempotency key was already used', 409);
    }
    throw error;
  } finally { client.release(); }
}

export async function saveTemplate(store: PostgresStore, input: TemplateInput) {
  const owner = await requireOwner(store, input?.apiKey, 'manage');
  const { name, subject, text, html } = validateTemplate(input);
  const result = await transaction(store, async (client) => {
    await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
    const existing = await client.query('SELECT id FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', [owner.tenantId, owner.projectId, name]);
    if (!existing.rowCount) await assertRoom(store, client, 'postry_templates', 'templates', owner);
    const templateId = existing.rows[0]?.id ?? randomUUID();
    return client.query(`INSERT INTO postry_templates(id,tenant_id,project_id,name,subject,text_body,html_body)
    VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,
    text_body=excluded.text_body,html_body=excluded.html_body,updated_at=clock_timestamp()
    RETURNING id,name,subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"`,
    [templateId, owner.tenantId, owner.projectId, name, subject,
      store.vault.seal(text, encryptionContext('templates', templateId, 'text_body', owner.tenantId, owner.projectId)),
      store.vault.seal(html, encryptionContext('templates', templateId, 'html_body', owner.tenantId, owner.projectId))]);
  });
  return openBodies(store, result.rows[0], 'templates', result.rows[0].id, owner.tenantId, owner.projectId);
}

export async function renderTemplate(store: PostgresStore, { apiKey, name, variables = {} }: RenderInput) {
  const owner = await requireOwner(store, apiKey, 'send');
  assertVariables(variables);
  const result = await store.pool.query('SELECT id,subject,text_body AS text,html_body AS html FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3',
    [owner.tenantId, owner.projectId, name]);
  if (!result.rowCount) throw httpError('template not found', 404);
  return applyTemplate(openBodies(store, result.rows[0], 'templates', result.rows[0].id, owner.tenantId, owner.projectId), variables);
}
