// SQLite: mailboxes, aliases and received mail.
import { randomUUID } from 'node:crypto';
import { groupThreads, validateAddress, validateLimit } from '../rules.js';
import type { ById, Keyed, Paging } from '../../types/common.js';
import { now, page, assertOpen, requireVerifiedDomain, authenticate, assertRoom, requireOwner, transaction } from './context.js';
import type { Postry } from '../index.js';

export function deleteMailbox(store: Postry, { apiKey, id }: Partial<ById> = {}) {
  const owner = requireOwner(store, apiKey, 'manage');
  const scope = [owner.tenant_id, owner.project_id, String(id)];
  return transaction(store, () => {
    const mailbox = store.db.prepare('SELECT address FROM mailboxes WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
    if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
    const aliases = store.db.prepare('SELECT address FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND mailbox_id=?').all(...scope);
    for (const { address } of [mailbox, ...aliases]) store.db.prepare('DELETE FROM mailbox_addresses WHERE address=?').run(address.toLowerCase());
    store.db.prepare('DELETE FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND mailbox_id=?').run(...scope);
    store.db.prepare('DELETE FROM inbound_messages WHERE tenant_id=? AND project_id=? AND mailbox_id=?').run(...scope);
    store.db.prepare('DELETE FROM mailboxes WHERE tenant_id=? AND project_id=? AND id=?').run(...scope);
    return { id: String(id), deleted: true };
  });
}

export function deleteAlias(store: Postry, { apiKey, id }: Partial<ById> = {}) {
  const owner = requireOwner(store, apiKey, 'manage');
  const scope = [owner.tenant_id, owner.project_id, String(id)];
  return transaction(store, () => {
    const alias = store.db.prepare('SELECT address FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND id=?').get(...scope);
    if (!alias) throw Object.assign(new Error('alias not found'), { statusCode: 404 });
    store.db.prepare('DELETE FROM mailbox_addresses WHERE address=?').run(alias.address.toLowerCase());
    store.db.prepare('DELETE FROM mailbox_aliases WHERE tenant_id=? AND project_id=? AND id=?').run(...scope);
    return { id: String(id), deleted: true };
  });
}

export function createMailbox(store: Postry, { tenantId, projectId, address, apiKey }: Keyed & { address: string; tenantId?: string; projectId?: string }) {
  assertOpen(store);
  const owner = authenticate(store, apiKey, 'manage');
  if (!owner || (tenantId && owner.tenant_id !== tenantId) || (projectId && owner.project_id !== projectId)) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  address = validateAddress(address, 'address').toLowerCase();
  const id = randomUUID();
  store.db.exec('BEGIN IMMEDIATE');
  try {
    requireVerifiedDomain(store, owner, address, 'mailbox');
    assertRoom(store, 'mailboxes', 'mailboxes', owner);
    store.db.prepare('INSERT INTO mailbox_addresses(address) VALUES(?)').run(address);
    store.db.prepare('INSERT INTO mailboxes(id,tenant_id,project_id,address,created_at) VALUES(?,?,?,?,?)').run(id, owner.tenant_id, owner.project_id, address, now());
    store.db.exec('COMMIT');
  } catch (error: any) {
    store.db.exec('ROLLBACK');
    if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) {
      throw Object.assign(new Error('mailbox address is already registered'), { statusCode: 409 });
    }
    if (error.statusCode) throw error;
    throw error;
  }
  return { id, tenantId: owner.tenant_id, projectId: owner.project_id, address };
}

export function listMailboxes(store: Postry, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  assertOpen(store);
  const cursor = page(before, beforeId, 'created_at');
  const owner = authenticate(store, apiKey, 'read', true);
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  validateLimit(limit);
  const mine = owner.member ? 'AND id IN (SELECT value FROM json_each(?))' : '';
  return store.db.prepare(`SELECT id,tenant_id AS tenantId,project_id AS projectId,address,created_at AS createdAt FROM mailboxes WHERE tenant_id=? AND project_id=? ${mine} ${cursor.sql} ${cursor.order} LIMIT ?`)
    .all(owner.tenant_id, owner.project_id, ...(owner.member ? [JSON.stringify(owner.member.mailboxIds)] : []), ...cursor.args, limit);
}

export function createAlias(store: Postry, { apiKey, mailboxId, address }: Keyed & { mailboxId: string; address: string }) {
  assertOpen(store);
  const owner = authenticate(store, apiKey, 'manage');
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  address = validateAddress(address, 'address').toLowerCase();
  const mailbox = store.db.prepare('SELECT id FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(mailboxId, owner.tenant_id, owner.project_id);
  if (!mailbox) throw Object.assign(new Error('mailbox not found'), { statusCode: 404 });
  const alias = { id: randomUUID(), tenantId: owner.tenant_id, projectId: owner.project_id, mailboxId, address };
  store.db.exec('BEGIN IMMEDIATE');
  try {
    requireVerifiedDomain(store, owner, address, 'alias');
    assertRoom(store, 'mailbox_aliases', 'aliases', owner);
    store.db.prepare('INSERT INTO mailbox_addresses(address) VALUES(?)').run(address);
    store.db.prepare('INSERT INTO mailbox_aliases(id,tenant_id,project_id,mailbox_id,address,created_at) VALUES(?,?,?,?,?,?)')
      .run(alias.id, alias.tenantId, alias.projectId, alias.mailboxId, alias.address, now());
    store.db.exec('COMMIT');
  } catch (error: any) {
    store.db.exec('ROLLBACK');
    if (error.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/.test(error.message)) {
      throw Object.assign(new Error('address is already registered'), { statusCode: 409 });
    }
    throw error;
  }
  return alias;
}

export function listThreads(store: Postry, { apiKey, mailboxId, limit = 50 }: Partial<Keyed & { mailboxId: string; limit?: number }> = {}) {
  validateLimit(limit);
  return groupThreads(store.listMailboxMessages({ apiKey, mailboxId, limit: 100 }), limit);
}
