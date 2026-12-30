// SQLite: schema, retention, key rotation, export and backup.
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, cpSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { normalizeInstant } from '../access.js';
import { SEALED_COLUMNS } from '../vault.js';
import { badRequest, fileSha256, assertOpen, requireOwner, transaction } from './context.js';
import { attachmentKeys, loadAttachments, reencryptAttachments } from './attachments.js';
import { assertBackupKey, sealArchive } from '../backup-archive.js';
import { exportedAttachments, writeExport } from '../export-file.js';
import { withholdCode } from '../forwarding-rules.js';
import { httpError, withEnvelope } from '../rules.js';
import { openBodies } from './context.js';
import { encryptionContext } from '../vault.js';
// Retention: removes finished outbound mail, inbound mail and events older than the cutoff.
export function purge(store, { apiKey, before } = {}) {
    const owner = requireOwner(store, apiKey, 'manage');
    const cutoff = normalizeInstant(before, 'before');
    if (!cutoff)
        throw badRequest('before is required');
    const scope = [owner.tenant_id, owner.project_id, cutoff];
    const finished = `SELECT id FROM messages WHERE tenant_id=? AND project_id=? AND created_at<?
    AND status IN ('captured_local','accepted_by_smtp','partial_bounce','bounced','delivered_to_remote','failed','cancelled')`;
    // The files are listed inside the transaction: another process may be finishing messages meanwhile.
    const { files, ...result } = transaction(store, () => {
        const files = attachmentKeys(store, finished, scope);
        for (const table of ['draft_sends', 'delivery_recipients', 'dsn_reports', 'local_captures', 'jobs']) {
            store.db.prepare(`DELETE FROM ${table} WHERE message_id IN (${finished})`).run(...scope);
        }
        store.db.prepare(`UPDATE delivery_events SET message_id=NULL WHERE message_id IN (${finished})`).run(...scope);
        const events = store.db.prepare('DELETE FROM delivery_events WHERE tenant_id=? AND project_id=? AND created_at<?').run(...scope).changes;
        const messages = store.db.prepare(`DELETE FROM messages WHERE id IN (${finished})`).run(...scope).changes;
        const inbound = store.db.prepare('DELETE FROM inbound_messages WHERE tenant_id=? AND project_id=? AND created_at<?').run(...scope).changes;
        return { files, messages: Number(messages), inbound: Number(inbound), events: Number(events) };
    });
    // shortcut: a crash here leaves unreferenced files; add a sweep if that ever matters.
    for (const file of files)
        store.blobs.delete(file);
    return result;
}
// Rewrites stored bodies under the active key; run after rotating it and before dropping the old one.
export function reencrypt(store) {
    assertOpen(store);
    let rows = 0;
    for (const [table, columns] of SEALED_COLUMNS) {
        for (const { id } of store.db.prepare(`SELECT id FROM ${table}`).all()) {
            transaction(store, () => {
                const row = store.db.prepare(`SELECT tenant_id,project_id,${columns.join(',')} FROM ${table} WHERE id=?`).get(id);
                const stale = columns.filter((column) => store.vault.stale(row[column]));
                if (!stale.length)
                    return;
                const context = (column) => encryptionContext(table, id, column, row.tenant_id, row.project_id);
                const values = stale.map((column) => (column === 'raw_mime'
                    ? store.vault.sealBytes(store.vault.openBytes(row[column], context(column)), context(column))
                    : store.vault.seal(store.vault.open(row[column], context(column)), context(column))));
                store.db.prepare(`UPDATE ${table} SET ${stale.map((column) => `${column}=?`).join(',')} WHERE id=?`).run(...values, id);
                rows += 1;
            });
        }
    }
    return { rows: rows + reencryptAttachments(store) };
}
function archiveEntries(database, files) {
    const attachments = existsSync(files) ? readdirSync(files, { recursive: true, withFileTypes: true }) : [];
    return [{ name: 'database', path: database }, ...attachments.filter((entry) => entry.isFile() && !entry.name.endsWith('.tmp')).map((entry) => {
            const path = join(entry.parentPath, entry.name);
            return { name: `attachments/${relative(files, path).split(sep).join('/')}`, path };
        })];
}
export async function backup(store, { destination, encryptionKey } = {}) {
    assertOpen(store);
    if (encryptionKey !== undefined)
        assertBackupKey(encryptionKey);
    if (typeof destination !== 'string' || !destination)
        throw new TypeError('backup destination is required');
    const target = resolve(destination);
    if (target === store.databasePath)
        throw new TypeError('backup destination must differ from the active database');
    if (existsSync(target))
        throw Object.assign(new Error('backup destination already exists'), { code: 'EEXIST' });
    mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
    // Written inside a private directory so the copy is never readable by others, then linked without overwriting.
    const staging = mkdtempSync(join(dirname(target), '.backup-'));
    const partial = join(staging, 'copy.sqlite');
    try {
        store.db.exec(`VACUUM INTO '${partial.replaceAll("'", "''")}'`);
        chmodSync(partial, 0o600);
        const files = join(store.dataDir, 'attachments');
        if (encryptionKey) {
            const sealed = join(staging, 'sealed');
            sealArchive(archiveEntries(partial, files), sealed, encryptionKey);
            linkSync(sealed, target);
        }
        else {
            linkSync(partial, target);
            if (existsSync(files))
                cpSync(files, `${target}.attachments`, { recursive: true, errorOnExist: true, force: false });
        }
    }
    finally {
        rmSync(staging, { recursive: true, force: true });
    }
    return { path: target, sha256: await fileSha256(target), sizeBytes: statSync(target).size };
}
function* exportRecords(store, tenantId, projectId) {
    const scope = [tenantId, projectId];
    const ids = (table) => store.db.prepare(`SELECT id FROM ${table} WHERE tenant_id=? AND project_id=? ORDER BY created_at,id`).all(...scope).map((row) => String(row.id));
    const message = store.db.prepare(`SELECT id,from_address AS "from",to_json AS "to",subject,text_body AS text,html_body AS html,extra_json AS extra,status,
    created_at AS createdAt,idempotency_key AS key FROM messages WHERE id=?`);
    for (const id of ids('messages')) {
        const { key, to, ...row } = message.get(id);
        const open = withholdCode(key, withEnvelope({ ...openBodies(store, row, 'messages', id, tenantId, projectId), to: JSON.parse(to) }));
        yield { type: 'message', ...open, attachments: exportedAttachments(loadAttachments(store, { tenantId, projectId }, id)) };
    }
    const inbound = store.db.prepare(`SELECT i.id,m.address AS mailbox,i.envelope_from AS envelopeFrom,i.subject,i.text_body AS text,i.html_body AS html,i.raw_mime AS raw,
    i.status,i.folder,i.labels_json AS labels,i.seen_at AS seenAt,i.created_at AS createdAt FROM inbound_messages i JOIN mailboxes m ON m.id=i.mailbox_id WHERE i.id=?`);
    for (const id of ids('inbound_messages')) {
        const { raw, labels, ...row } = inbound.get(id);
        const mime = store.vault.openBytes(raw, encryptionContext('inbound_messages', id, 'raw_mime', tenantId, projectId));
        yield { type: 'inbound', ...openBodies(store, row, 'inbound_messages', id, tenantId, projectId), labels: JSON.parse(labels), raw: mime.toString('base64') };
    }
    const event = store.db.prepare('SELECT payload_json AS payload FROM delivery_events WHERE id=?');
    for (const id of ids('delivery_events')) {
        const { type: eventType, ...payload } = JSON.parse(String(event.get(id).payload));
        yield { ...payload, type: 'event', eventType };
    }
}
// Everything a project sent, received and logged. Keys and other secrets are not part of it.
export async function exportProject(store, { tenantId, projectId, destination } = {}) {
    assertOpen(store);
    if (!store.db.prepare('SELECT 1 FROM projects WHERE tenant_id=? AND id=?').get(String(tenantId), String(projectId)))
        throw httpError('project not found', 404);
    // One read snapshot, filled without yielding: nothing else in this process can write into the open transaction.
    // shortcut: the event loop waits for the whole export; read through a second connection if that ever hurts a running server.
    return writeExport(destination, (emit) => {
        store.db.exec('BEGIN');
        try {
            for (const record of exportRecords(store, String(tenantId), String(projectId)))
                emit(record);
        }
        finally {
            store.db.exec('COMMIT');
        }
    });
}
