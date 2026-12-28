// SQLite: schema, retention, key rotation and backup.
import { chmodSync, existsSync, linkSync, mkdirSync, mkdtempSync, rmdirSync, statSync, unlinkSync, cpSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { normalizeInstant } from '../access.js';
import { SEALED_COLUMNS, encryptionContext } from '../vault.js';
import { badRequest, fileSha256, assertOpen, requireOwner, transaction } from './context.js';
import { attachmentKeys, reencryptAttachments } from './attachments.js';
// Retention: removes finished outbound mail, inbound mail and events older than the cutoff.
export function purge(store, { apiKey, before } = {}) {
    const owner = requireOwner(store, apiKey, 'manage');
    const cutoff = normalizeInstant(before, 'before');
    if (!cutoff)
        throw badRequest('before is required');
    const scope = [owner.tenant_id, owner.project_id, cutoff];
    const finished = `SELECT id FROM messages WHERE tenant_id=? AND project_id=? AND created_at<?
    AND status IN ('captured_local','accepted_by_smtp','partial_bounce','bounced','delivered_to_remote','failed','cancelled')`;
    const files = attachmentKeys(store, finished, scope);
    const result = transaction(store, () => {
        for (const table of ['draft_sends', 'delivery_recipients', 'dsn_reports', 'local_captures', 'jobs']) {
            store.db.prepare(`DELETE FROM ${table} WHERE message_id IN (${finished})`).run(...scope);
        }
        store.db.prepare(`UPDATE delivery_events SET message_id=NULL WHERE message_id IN (${finished})`).run(...scope);
        const events = store.db.prepare('DELETE FROM delivery_events WHERE tenant_id=? AND project_id=? AND created_at<?').run(...scope).changes;
        const messages = store.db.prepare(`DELETE FROM messages WHERE id IN (${finished})`).run(...scope).changes;
        const inbound = store.db.prepare('DELETE FROM inbound_messages WHERE tenant_id=? AND project_id=? AND created_at<?').run(...scope).changes;
        return { messages: Number(messages), inbound: Number(inbound), events: Number(events) };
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
export async function backup(store, { destination } = {}) {
    assertOpen(store);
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
        linkSync(partial, target);
        const files = join(store.dataDir, 'attachments');
        if (existsSync(files))
            cpSync(files, `${target}.attachments`, { recursive: true, errorOnExist: true, force: false });
    }
    finally {
        if (existsSync(partial))
            unlinkSync(partial);
        rmdirSync(staging);
    }
    return { path: target, sha256: await fileSha256(target), sizeBytes: statSync(target).size };
}
