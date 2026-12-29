// SQLite: rows describing attachments; their bytes are in the local file store.
import { granted } from '../access.js';
import { randomUUID } from 'node:crypto';
import { sha256, type Attachment } from '../attachment-rules.js';
import { inboundAttachments } from '../attachments.js';
import { httpError } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { ById } from '../../types/common.js';
import { assertOpen, requireOwner } from './context.js';
import type { Postry } from '../index.js';

type Scope = { tenantId: string; projectId: string };
const context = (id: string, { tenantId, projectId }: Scope) => encryptionContext('attachments', id, 'content', tenantId, projectId);

// Inside the caller's transaction. Files already written are removed if a later step fails.
export function storeAttachments(store: Postry, scope: Scope, messageId: string, attachments: Attachment[]): void {
  const { used } = store.db.prepare('SELECT coalesce(sum(size),0) AS used FROM attachments WHERE tenant_id=? AND project_id=?').get(scope.tenantId, scope.projectId);
  if (used + attachments.reduce((total, { size }) => total + size, 0) > store.limits.storedBytes) throw httpError('attachment storage quota reached', 413);
  const written: string[] = [];
  try {
    attachments.forEach((attachment, position) => {
      const id = randomUUID();
      store.blobs.put({ ...scope, key: id }, store.vault.sealBytes(attachment.content, context(id, scope)));
      written.push(id);
      store.db.prepare('INSERT INTO attachments(id,tenant_id,project_id,message_id,position,filename,content_type,size,sha256) VALUES(?,?,?,?,?,?,?,?,?)')
        .run(id, scope.tenantId, scope.projectId, messageId, position, attachment.filename, attachment.contentType, attachment.size, attachment.sha256);
    });
  } catch (error) {
    for (const key of written) store.blobs.delete({ ...scope, key });
    throw error;
  }
}

// A missing or altered file yields null content, which the MIME builder refuses to send.
export function loadAttachments(store: Postry, scope: Scope, messageId: string): Attachment[] {
  return store.db.prepare('SELECT id,filename,content_type AS contentType,size,sha256 FROM attachments WHERE tenant_id=? AND project_id=? AND message_id=? ORDER BY position')
    .all(scope.tenantId, scope.projectId, messageId).map(({ id, ...row }) => {
      let content: Buffer | null = null;
      try {
        const bytes: Buffer = store.vault.openBytes(store.blobs.get({ ...scope, key: id }).body, context(id, scope));
        if (sha256(bytes) === row.sha256) content = bytes;
      } catch { /* reported as unavailable */ }
      return { ...row, content };
    });
}

async function attachmentsOf(store: Postry, { apiKey, id }: ById): Promise<Attachment[]> {
  assertOpen(store);
  const owner = requireOwner(store, apiKey, 'read', true);
  const scope = { tenantId: owner.tenant_id, projectId: owner.project_id };
  const params = [String(id), owner.tenant_id, owner.project_id];
  if (!owner.member && store.db.prepare('SELECT 1 FROM messages WHERE id=? AND tenant_id=? AND project_id=?').get(...params)) return loadAttachments(store, scope, String(id));
  const inbound = store.db.prepare('SELECT mailbox_id,raw_mime,scan_status FROM inbound_messages WHERE id=? AND tenant_id=? AND project_id=?').get(...params);
  if (!inbound || !granted(owner.member, inbound.mailbox_id)) throw httpError('message not found', 404);
  if (inbound.scan_status === 'infected') throw httpError('the files of an infected message are not served', 409);
  return inboundAttachments(store.vault.openBytes(inbound.raw_mime, encryptionContext('inbound_messages', String(id), 'raw_mime', owner.tenant_id, owner.project_id)));
}

export async function listAttachments(store: Postry, input: ById) {
  return (await attachmentsOf(store, input)).map(({ filename, contentType, size, sha256: checksum }) => ({ filename, contentType, size, sha256: checksum }));
}

export async function getAttachment(store: Postry, { apiKey, id, index }: ById & { index: number }) {
  const attachment = (await attachmentsOf(store, { apiKey, id }))[Number(index)];
  if (!attachment) throw httpError('attachment not found', 404);
  if (!attachment.content) throw httpError('attachment content is unavailable', 410);
  return attachment;
}

// Keys of the files that go with the messages a query selects; delete them after the rows are gone.
export function attachmentKeys(store: Postry, messageQuery: string, params: unknown[]): Array<Scope & { key: string }> {
  return store.db.prepare(`SELECT id AS key,tenant_id AS tenantId,project_id AS projectId FROM attachments WHERE message_id IN (${messageQuery})`).all(...params);
}

export function reencryptAttachments(store: Postry): number {
  let rows = 0;
  for (const { id, tenantId, projectId } of store.db.prepare('SELECT id,tenant_id AS tenantId,project_id AS projectId FROM attachments').all()) {
    const object = { tenantId, projectId, key: id };
    const stored = store.blobs.get(object).body;
    if (!store.vault.stale(stored)) continue;
    store.blobs.put(object, store.vault.sealBytes(store.vault.openBytes(stored, context(id, object)), context(id, object)));
    rows += 1;
  }
  return rows;
}
