// PostgreSQL: rows describing attachments; their bytes are in the configured object store.
import { granted } from '../access.js';
import { randomUUID } from 'node:crypto';
import { sha256 } from '../attachment-rules.js';
import { inboundAttachments } from '../attachments.js';
import { httpError } from '../rules.js';
import { encryptionContext } from '../vault.js';
import { requireOwner } from './context.js';
const context = (id, { tenantId, projectId }) => encryptionContext('attachments', id, 'content', tenantId, projectId);
function blobsOf(store) {
    if (!store.blobs)
        throw httpError('attachments need an attachmentStore to be configured');
    return store.blobs;
}
// Inside the caller's transaction, which already holds the project lock. Written objects are removed on failure.
export async function storeAttachments(store, client, { tenantId, projectId }, messageId, attachments) {
    const blobs = blobsOf(store);
    const scope = { tenantId, projectId };
    const { rows: [{ used }] } = await client.query('SELECT coalesce(sum(size),0)::bigint AS used FROM postry_attachments WHERE tenant_id=$1 AND project_id=$2', [tenantId, projectId]);
    if (Number(used) + attachments.reduce((total, { size }) => total + size, 0) > store.limits.storedBytes)
        throw httpError('attachment storage quota reached', 413);
    const written = [];
    try {
        for (const [position, attachment] of attachments.entries()) {
            const id = randomUUID();
            await blobs.put({ ...scope, key: id }, store.vault.sealBytes(attachment.content, context(id, scope)));
            written.push(id);
            await client.query('INSERT INTO postry_attachments(id,tenant_id,project_id,message_id,position,filename,content_type,size,sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)', [id, tenantId, projectId, messageId, position, attachment.filename, attachment.contentType, attachment.size, attachment.sha256]);
        }
    }
    catch (error) {
        for (const key of written)
            await blobs.delete({ ...scope, key });
        throw error;
    }
}
// A missing or altered object yields null content, which the MIME builder refuses to send. A store that
// does not answer also sets `unreachable`: the object may well be there, so that failure passes.
export async function loadAttachments(store, client, { tenantId, projectId }, messageId) {
    const { rows } = await client.query('SELECT id,filename,content_type AS "contentType",size,sha256 FROM postry_attachments WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 ORDER BY position', [tenantId, projectId, messageId]);
    const scope = { tenantId, projectId };
    return Promise.all(rows.map(async ({ id, ...row }) => {
        let stored;
        try {
            stored = (await blobsOf(store).get({ ...scope, key: id })).body;
        }
        catch (error) {
            const missing = error.upstreamStatus === 404 || error.code === 'ENOENT';
            return { ...row, content: null, ...(!missing && { unreachable: true }) };
        }
        let content = null;
        try {
            const bytes = store.vault.openBytes(stored, context(id, scope));
            if (sha256(bytes) === row.sha256)
                content = bytes;
        }
        catch { /* reported as unavailable */ }
        return { ...row, content };
    }));
}
async function attachmentsOf(store, { apiKey, id }) {
    const owner = await requireOwner(store, apiKey, 'read', true);
    const params = [String(id), owner.tenantId, owner.projectId];
    if (!owner.member && (await store.pool.query('SELECT 1 FROM postry_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3', params)).rowCount) {
        return loadAttachments(store, store.pool, owner, String(id));
    }
    const inbound = await store.pool.query('SELECT mailbox_id,raw_mime,scan_status FROM postry_inbound_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3', params);
    if (!inbound.rowCount || !granted(owner.member, inbound.rows[0].mailbox_id))
        throw httpError('message not found', 404);
    if (inbound.rows[0].scan_status === 'infected')
        throw httpError('the files of an infected message are not served', 409);
    return inboundAttachments(store.vault.openBytes(inbound.rows[0].raw_mime, encryptionContext('inbound_messages', String(id), 'raw_mime', owner.tenantId, owner.projectId)));
}
export async function listAttachments(store, input) {
    return (await attachmentsOf(store, input)).map(({ filename, contentType, size, sha256: checksum }) => ({ filename, contentType, size, sha256: checksum }));
}
export async function getAttachment(store, { apiKey, id, index }) {
    const attachment = (await attachmentsOf(store, { apiKey, id }))[Number(index)];
    if (!attachment)
        throw httpError('attachment not found', 404);
    if (!attachment.content)
        throw httpError('attachment content is unavailable', attachment.unreachable ? 503 : 410);
    return attachment;
}
export async function reencryptAttachments(store) {
    let rows = 0;
    const all = await store.pool.query('SELECT id,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_attachments');
    for (const { id, tenantId, projectId } of all.rows) {
        const object = { tenantId, projectId, key: id };
        const blobs = blobsOf(store);
        const stored = (await blobs.get(object)).body;
        if (!store.vault.stale(stored))
            continue;
        await blobs.put(object, store.vault.sealBytes(store.vault.openBytes(stored, context(id, object)), context(id, object)));
        rows += 1;
    }
    return rows;
}
