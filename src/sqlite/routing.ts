// SQLite: where an address is delivered, the receiving rules and the release of held mail.
import { randomUUID } from 'node:crypto';
import { httpError } from '../rules.js';
import { normalizeMailDomain } from '../domain-verification.js';
import { validateRule, type Rule } from '../mailbox-rules.js';
import type { ById, Keyed, RoutingInput, RuleInput } from '../../types/common.js';
import { assertRoom, deleteOne, json, now, requireOwner, transaction, type KeyRow } from './context.js';
import type { Postry } from '../index.js';

export interface Recipient { id: string; tenant_id: string; project_id: string }

const EXACT = `SELECT id,tenant_id,project_id FROM mailboxes WHERE lower(address)=?
  UNION ALL SELECT m.id,m.tenant_id,m.project_id FROM mailbox_aliases a JOIN mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=? LIMIT 2`;

// A mailbox or alias first. Otherwise only a project that has proved the domain can take the address: postmaster and
// abuse must reach somebody (RFC 5321 and 2142), any other name only with a catch-all.
export function resolveRecipient(store: Postry, address: string): Recipient | null {
  const exact = store.db.prepare(EXACT).all(address, address);
  if (exact.length) return exact.length === 1 ? exact[0] : null;
  const [local, domain] = [address.slice(0, address.lastIndexOf('@')), address.slice(address.lastIndexOf('@') + 1)];
  const owners = store.db.prepare('SELECT tenant_id,project_id FROM verified_domains WHERE domain=? AND verified_at IS NOT NULL LIMIT 2').all(domain);
  if (owners.length !== 1) return null;
  const { tenant_id: tenantId, project_id: projectId } = owners[0];
  const routing = store.db.prepare('SELECT catch_all_mailbox_id AS catchAll,postmaster_mailbox_id AS postmaster FROM domain_routing WHERE tenant_id=? AND project_id=? AND domain=?').get(tenantId, projectId, domain);
  const reserved = local === 'postmaster' || local === 'abuse';
  const wanted = reserved ? [routing?.postmaster, routing?.catchAll] : [routing?.catchAll];
  const find = (sql: string, value: string) => store.db.prepare(`SELECT id,tenant_id,project_id FROM mailboxes WHERE tenant_id=? AND project_id=? AND ${sql} ORDER BY created_at,rowid LIMIT 1`).get(tenantId, projectId, value);
  for (const id of wanted) {
    const mailbox = id && find('id=?', id);
    if (mailbox) return mailbox;
  }
  return reserved ? find("substr(lower(address),instr(address,'@')+1)=?", domain) ?? null : null;
}

export function rulesFor(store: Postry, { tenantId, projectId }: { tenantId: string; projectId: string }, mailboxId: string): Rule[] {
  return store.db.prepare('SELECT rule_json FROM inbound_rules WHERE tenant_id=? AND project_id=? AND (mailbox_id IS NULL OR mailbox_id=?) ORDER BY created_at,rowid')
    .all(tenantId, projectId, mailboxId).map((row) => JSON.parse(row.rule_json));
}

function requireMailbox(store: Postry, owner: KeyRow, mailboxId: unknown): void {
  if (!store.db.prepare('SELECT 1 FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(String(mailboxId), owner.tenant_id, owner.project_id)) throw httpError('mailbox not found', 404);
}

export function createRule(store: Postry, { apiKey, mailboxId, ...input }: Keyed & RuleInput & { mailboxId?: string | null }) {
  const owner = requireOwner(store, apiKey, 'manage');
  const rule = validateRule(input);
  const id = randomUUID();
  transaction(store, () => {
    if (mailboxId !== undefined && mailboxId !== null) requireMailbox(store, owner, mailboxId);
    assertRoom(store, 'inbound_rules', 'rules', owner);
    store.db.prepare('INSERT INTO inbound_rules(id,tenant_id,project_id,mailbox_id,rule_json,created_at) VALUES(?,?,?,?,?,?)')
      .run(id, owner.tenant_id, owner.project_id, mailboxId ?? null, json(rule), now());
  });
  return { id, mailboxId: mailboxId ?? null, ...rule };
}

export function listRules(store: Postry, { apiKey }: Keyed = {}) {
  const owner = requireOwner(store, apiKey, 'read');
  return store.db.prepare('SELECT id,mailbox_id,rule_json FROM inbound_rules WHERE tenant_id=? AND project_id=? ORDER BY created_at,rowid')
    .all(owner.tenant_id, owner.project_id).map((row) => ({ id: row.id, mailboxId: row.mailbox_id, ...JSON.parse(row.rule_json) as Rule }));
}

export function deleteRule(store: Postry, { apiKey, id }: ById) {
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM inbound_rules WHERE tenant_id=? AND project_id=? AND id=?', id, 'rule');
}

export function setDomainRouting(store: Postry, { apiKey, domain, catchAllMailboxId = null, postmasterMailboxId = null }: RoutingInput) {
  const owner = requireOwner(store, apiKey, 'manage');
  const name = normalizeMailDomain(domain);
  return transaction(store, () => {
    if (!store.db.prepare('SELECT 1 FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=? AND verified_at IS NOT NULL').get(name, owner.tenant_id, owner.project_id)) {
      throw httpError('sender domain has not been verified', 403);
    }
    for (const id of [catchAllMailboxId, postmasterMailboxId]) if (id !== null) requireMailbox(store, owner, id);
    store.db.prepare(`INSERT INTO domain_routing(tenant_id,project_id,domain,catch_all_mailbox_id,postmaster_mailbox_id) VALUES(?,?,?,?,?)
      ON CONFLICT(tenant_id,project_id,domain) DO UPDATE SET catch_all_mailbox_id=excluded.catch_all_mailbox_id,postmaster_mailbox_id=excluded.postmaster_mailbox_id`)
      .run(owner.tenant_id, owner.project_id, name, catchAllMailboxId, postmasterMailboxId);
    return { domain: name, catchAllMailboxId, postmasterMailboxId };
  });
}

export function listDomainRouting(store: Postry, { apiKey }: Keyed = {}) {
  const owner = requireOwner(store, apiKey, 'read');
  return store.db.prepare(`SELECT domain,catch_all_mailbox_id AS catchAllMailboxId,postmaster_mailbox_id AS postmasterMailboxId FROM domain_routing
    WHERE tenant_id=? AND project_id=? ORDER BY domain`).all(owner.tenant_id, owner.project_id).map((row) => ({ ...row }));
}

export function releaseMessage(store: Postry, { apiKey, id }: ById) {
  const owner = requireOwner(store, apiKey, 'manage');
  return transaction(store, () => {
    const row = store.db.prepare('SELECT status,scan_status AS scan FROM inbound_messages WHERE id=? AND tenant_id=? AND project_id=?').get(String(id), owner.tenant_id, owner.project_id);
    if (!row) throw httpError('message not found', 404);
    if (row.status !== 'quarantined') throw httpError('the message is not quarantined', 409);
    if (row.scan === 'infected') throw httpError('an infected message cannot be released', 409);
    store.db.prepare("UPDATE inbound_messages SET status='accepted' WHERE id=? AND tenant_id=? AND project_id=?").run(String(id), owner.tenant_id, owner.project_id);
    return { id: String(id), status: 'accepted' };
  });
}
