// SQLite: the single write of a received message.
import { randomUUID } from 'node:crypto';
import { encryptionContext } from '../vault.js';
import type { ApiKeyOwner } from '../../types/common.js';
import type { InboundDelivery } from '../inbound-smtp.js';
import { now, json } from './context.js';
import { rulesFor } from './routing.js';
import { queueForwards } from './forwarding.js';
import { settle, type ScanVerdict } from '../mailbox-rules.js';
import type { Postry } from '../index.js';

// Returns the status the message was stored with, or false, storing nothing, when the project quota has no room.
export function insertInbound(store: Postry, { tenantId, projectId }: ApiKeyOwner, mailboxId: string, { raw, content, envelopeFrom, status, authResults, scan = 'not_scanned' }: Omit<InboundDelivery, 'recipients' | 'report' | 'authResults' | 'scan'> & { authResults: unknown; scan?: ScanVerdict }): string | false {
  const id = randomUUID();
  const context = (column: string) => encryptionContext('inbound_messages', id, column, tenantId, projectId);
  const sealedRaw = store.vault.sealBytes(raw, context('raw_mime'));
  const { used } = store.db.prepare('SELECT coalesce(sum(length(raw_mime)),0) AS used FROM inbound_messages WHERE tenant_id=? AND project_id=?').get(tenantId, projectId);
  if (used + sealedRaw.length > store.limits.storedBytes) return false;
  const settled = settle(rulesFor(store, { tenantId, projectId }, mailboxId), { from: content.sender ?? envelopeFrom, subject: content.subject, status, scan });
  store.db.prepare(`INSERT INTO inbound_messages(id,tenant_id,project_id,mailbox_id,envelope_from,subject,text_body,html_body,raw_mime,created_at,status,auth_results_json,message_id_header,in_reply_to,references_json,from_address,scan_status,folder,labels_json,seen_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(id, tenantId, projectId, mailboxId, envelopeFrom, content.subject,
    store.vault.seal(content.text, context('text_body')), store.vault.seal(content.html, context('html_body')), sealedRaw, now(), settled.status, json(authResults),
    content.messageId, content.inReplyTo, json(content.references), content.sender ?? envelopeFrom,
    scan, settled.folder, json(settled.labels), settled.seen ? now() : null);
  queueForwards(store, { tenantId, projectId }, mailboxId, id, envelopeFrom, settled.status);
  return settled.status;
}
