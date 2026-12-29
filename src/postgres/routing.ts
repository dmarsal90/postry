// PostgreSQL: where an address is delivered, the receiving rules and the release of held mail.
import { randomUUID } from 'node:crypto';
import type { Queryable } from 'pg';
import { httpError } from '../rules.js';
import { normalizeMailDomain } from '../domain-verification.js';
import { validateRule, type Rule } from '../mailbox-rules.js';
import type { ById, Keyed, RoutingInput, RuleInput } from '../../types/common.js';
import { assertRoom, deleteOne, requireOwner, transaction, type Owner } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export interface Recipient { id: string; tenantId: string; projectId: string }

const COLUMNS = 'id,tenant_id AS "tenantId",project_id AS "projectId"';

// A mailbox or alias first. Otherwise only a project that has proved the domain can take the address: postmaster and
// abuse must reach somebody (RFC 5321 and 2142), any other name only with a catch-all.
export async function resolveRecipient(db: Queryable, address: string): Promise<Recipient | null> {
  const exact = await db.query(`SELECT ${COLUMNS} FROM postry_mailboxes WHERE lower(address)=$1
    UNION ALL SELECT m.id,m.tenant_id AS "tenantId",m.project_id AS "projectId" FROM postry_mailbox_aliases a
    JOIN postry_mailboxes m ON m.id=a.mailbox_id AND m.tenant_id=a.tenant_id AND m.project_id=a.project_id WHERE lower(a.address)=$1 LIMIT 2`, [address]);
  if (exact.rowCount) return exact.rowCount === 1 ? exact.rows[0] : null;
  const [local, domain] = [address.slice(0, address.lastIndexOf('@')), address.slice(address.lastIndexOf('@') + 1)];
  const owners = await db.query(`SELECT tenant_id AS "tenantId",project_id AS "projectId" FROM postry_verified_domains WHERE domain=$1 AND verified_at IS NOT NULL LIMIT 2`, [domain]);
  if (owners.rowCount !== 1) return null;
  const { tenantId, projectId } = owners.rows[0];
  const { rows: [routing] } = await db.query(`SELECT catch_all_mailbox_id AS "catchAll",postmaster_mailbox_id AS postmaster FROM postry_domain_routing
    WHERE tenant_id=$1 AND project_id=$2 AND domain=$3`, [tenantId, projectId, domain]);
  const reserved = local === 'postmaster' || local === 'abuse';
  const wanted = reserved ? [routing?.postmaster, routing?.catchAll] : [routing?.catchAll];
  const find = async (sql: string, value: string): Promise<Recipient | undefined> => (await db.query(`SELECT ${COLUMNS} FROM postry_mailboxes
    WHERE tenant_id=$1 AND project_id=$2 AND ${sql} ORDER BY created_at,id LIMIT 1`, [tenantId, projectId, value])).rows[0];
  for (const id of wanted) {
    const mailbox = id && await find('id=$3', id);
    if (mailbox) return mailbox;
  }
  return reserved ? await find("split_part(lower(address),'@',2)=$3", domain) ?? null : null;
}

export async function rulesFor(db: Queryable, { tenantId, projectId }: Owner, mailboxId: string): Promise<Rule[]> {
  const { rows } = await db.query('SELECT rule FROM postry_inbound_rules WHERE tenant_id=$1 AND project_id=$2 AND (mailbox_id IS NULL OR mailbox_id=$3) ORDER BY created_at,id',
    [tenantId, projectId, mailboxId]);
  return rows.map((row) => row.rule);
}

async function requireMailbox(db: Queryable, owner: Owner, mailboxId: unknown): Promise<void> {
  const found = await db.query('SELECT 1 FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3', [String(mailboxId), owner.tenantId, owner.projectId]);
  if (!found.rowCount) throw httpError('mailbox not found', 404);
}

export async function createRule(store: PostgresStore, { apiKey, mailboxId, ...input }: Keyed & RuleInput & { mailboxId?: string | null }) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const rule = validateRule(input);
  const id = randomUUID();
  await transaction(store, async (client) => {
    if (mailboxId !== undefined && mailboxId !== null) await requireMailbox(client, owner, mailboxId);
    await assertRoom(store, client, 'postry_inbound_rules', 'rules', owner);
    await client.query('INSERT INTO postry_inbound_rules(id,tenant_id,project_id,mailbox_id,rule) VALUES($1,$2,$3,$4,$5::jsonb)',
      [id, owner.tenantId, owner.projectId, mailboxId ?? null, JSON.stringify(rule)]);
  });
  return { id, mailboxId: mailboxId ?? null, ...rule };
}

export async function listRules(store: PostgresStore, { apiKey }: Keyed = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  const { rows } = await store.pool.query('SELECT id,mailbox_id,rule FROM postry_inbound_rules WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at,id', [owner.tenantId, owner.projectId]);
  return rows.map((row) => ({ id: row.id, mailboxId: row.mailbox_id, ...row.rule as Rule }));
}

export async function deleteRule(store: PostgresStore, { apiKey, id }: ById) {
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM postry_inbound_rules WHERE tenant_id=$1 AND project_id=$2 AND id=$3', id, 'rule');
}

export async function setDomainRouting(store: PostgresStore, { apiKey, domain, catchAllMailboxId = null, postmasterMailboxId = null }: RoutingInput) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const name = normalizeMailDomain(domain);
  return transaction(store, async (client) => {
    const proven = await client.query('SELECT 1 FROM postry_verified_domains WHERE domain=$1 AND tenant_id=$2 AND project_id=$3 AND verified_at IS NOT NULL', [name, owner.tenantId, owner.projectId]);
    if (!proven.rowCount) throw httpError('sender domain has not been verified', 403);
    for (const id of [catchAllMailboxId, postmasterMailboxId]) if (id !== null) await requireMailbox(client, owner, id);
    await client.query(`INSERT INTO postry_domain_routing(tenant_id,project_id,domain,catch_all_mailbox_id,postmaster_mailbox_id) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(tenant_id,project_id,domain) DO UPDATE SET catch_all_mailbox_id=excluded.catch_all_mailbox_id,postmaster_mailbox_id=excluded.postmaster_mailbox_id`,
    [owner.tenantId, owner.projectId, name, catchAllMailboxId, postmasterMailboxId]);
    return { domain: name, catchAllMailboxId, postmasterMailboxId };
  });
}

export async function listDomainRouting(store: PostgresStore, { apiKey }: Keyed = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  const { rows } = await store.pool.query(`SELECT domain,catch_all_mailbox_id AS "catchAllMailboxId",postmaster_mailbox_id AS "postmasterMailboxId" FROM postry_domain_routing
    WHERE tenant_id=$1 AND project_id=$2 ORDER BY domain`, [owner.tenantId, owner.projectId]);
  return rows;
}

export async function releaseMessage(store: PostgresStore, { apiKey, id }: ById) {
  const owner = await requireOwner(store, apiKey, 'manage');
  return transaction(store, async (client) => {
    const { rows: [row] } = await client.query('SELECT status,scan_status AS scan FROM postry_inbound_messages WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE',
      [String(id), owner.tenantId, owner.projectId]);
    if (!row) throw httpError('message not found', 404);
    if (row.status !== 'quarantined') throw httpError('the message is not quarantined', 409);
    if (row.scan === 'infected') throw httpError('an infected message cannot be released', 409);
    await client.query("UPDATE postry_inbound_messages SET status='accepted' WHERE id::text=$1 AND tenant_id=$2 AND project_id=$3", [String(id), owner.tenantId, owner.projectId]);
    return { id: String(id), status: 'accepted' };
  });
}
