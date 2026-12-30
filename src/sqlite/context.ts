// SQLite: what every operation needs: authentication, ownership, quotas and transactions.
import { TOKEN_PREFIX } from '../user-rules.js';
import { memberRefused, type MemberAccess } from '../access.js';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { forbidden, limitReached, requireAllowedSender } from '../access.js';
import { domainOfAddress } from '../domain-verification.js';
import { httpError, pageCursor } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { Route } from '../connections.js';
import type { Encryption, Limits, SmtpTransport, TxtResolver, Webhook, WebhookDestinationOptions, Scope, OAuthClients, KeyRestrictions } from '../../types/common.js';
import type { Postry } from '../index.js';

// The driver does not know the shape of a row; each query does.
export type Sqlite = Omit<DatabaseSync, 'prepare'> & { prepare(sql: string): { get(...args: unknown[]): any; all(...args: unknown[]): any[]; run(...args: unknown[]): { changes: number | bigint } } };

export interface KeyRow { id: string; tenant_id: string; project_id: string; scopes: string; restrictions_json: string; member?: MemberAccess }

export const restrictionsOf = (owner: KeyRow): KeyRestrictions => JSON.parse(owner.restrictions_json);

export interface Settings {
  maxPendingJobs: number; smtpTransport: SmtpTransport | null; webhook: Webhook | null; webhookDestinations: WebhookDestinationOptions; allowPublicSmtp: boolean;
  domainResolver: TxtResolver; limits?: Limits; encryption?: Encryption | null;
  oauthClients: OAuthClients; providerFetch: typeof fetch; providerSending: boolean; smtpConnections: import('../../types/common.js').SmtpConnectionOptions; scanner: import('../../types/common.js').Scanner | null;
}

export interface EventInput { tenantId: string; projectId: string; messageId?: string | null; type: string; data: unknown }

export interface Job {
  id: string; tenantId: string; projectId: string; messageId: string; attempts: number; workerId: string; leaseExpiresAt: string;
  message: { from: string; to: string[]; subject: string; text: string; html: string; via?: { provider: 'google' | 'microsoft' | 'smtp'; account: string } };
}

export const now = () => new Date().toISOString();

export const digest = (secret: string) => createHash('sha256').update(secret).digest();

export const json = (value: unknown) => JSON.stringify(value);

export const badRequest = (message: string) => httpError(message);

export async function fileSha256(path: string): Promise<string> {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

// Composite keyset cursor: (column, id) descending.
export function page(before: unknown, beforeId: unknown, column: string): { args: string[]; sql: string; order: string } {
  const { time, id } = pageCursor(before, beforeId);
  const order = `ORDER BY ${column} DESC, id DESC`;
  if (!time) return { args: [], sql: '', order };
  if (!id) return { args: [time], sql: `AND ${column}<?`, order };
  return { args: [time, time, id], sql: `AND (${column}<? OR (${column}=? AND id<?))`, order };
}

export function assertOpen(store: Postry) { if (store.closed) throw new Error('Postry is closed'); }

export function recordEvent(store: Postry, { tenantId, projectId, messageId = null, type, data }: EventInput) {
  const createdAt = now();
  const id = randomUUID();
  const payload = { id, type, createdAt, data };
  store.db.prepare(`INSERT INTO delivery_events(id,tenant_id,project_id,message_id,event_type,payload_json,status,attempts,available_at,created_at)
    VALUES(?,?,?,?,?,?,'queued',0,?,?)`).run(id, tenantId, projectId, messageId, type, JSON.stringify(payload), createdAt, createdAt);
  return id;
}

// Only an explicit providerSending lets a connected account carry mail.
export function senderRoute(store: Postry, { tenant_id: tenantId, project_id: projectId }: { tenant_id: string; project_id: string }, from: string): Route | undefined {
  if (!store.providerSending) return undefined;
  return store.db.prepare("SELECT provider,account FROM provider_connections WHERE tenant_id=? AND project_id=? AND account=? AND status='active' AND provider<>'imap' ORDER BY created_at,id LIMIT 1")
    .get(tenantId, projectId, from.toLowerCase());
}

export function requireVerifiedDomain(store: Postry, owner: KeyRow, address: string, resource: string): void {
  if (resource === 'sender') requireAllowedSender(restrictionsOf(owner), address);
  // Mail for a connected account leaves only through that account's server, which decides what it may send as; Postry never signs it.
  if (resource === 'sender' && senderRoute(store, owner, address)) return;
  const domain = domainOfAddress(address);
  if (!store.smtpTransport && owner.tenant_id === 'local' && domain.endsWith('.test')) return;
  const verified = store.db.prepare('SELECT 1 FROM verified_domains WHERE domain=? AND tenant_id=? AND project_id=? AND verified_at IS NOT NULL')
    .get(domain, owner.tenant_id, owner.project_id);
  if (!verified) throw Object.assign(new Error(`${resource} domain has not been verified for this project`), { statusCode: 403 });
}

// `member` marks the few operations a mailbox member may use; everything else refuses them without having to ask.
export function authenticate(store: Postry, secret: unknown, scope?: Scope, member = false): KeyRow | null {
  if (typeof secret !== 'string' || secret.length < 20 || secret.length > 256) return null;
  if (secret.startsWith(TOKEN_PREFIX)) return userOwner(store, secret, member);
  const key = store.db.prepare('SELECT id,tenant_id,project_id,scopes,restrictions_json FROM api_keys WHERE digest=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)')
    .get(digest(secret), now());
  if (!key) return null;
  if (scope && !key.scopes.split(',').includes(scope)) throw forbidden(scope);
  return key;
}

// The role and the mailboxes are read on every call, so taking access away is immediate.
function userOwner(store: Postry, token: string, member: boolean): KeyRow | null {
  const row = store.db.prepare(`SELECT t.user_id AS userId,t.tenant_id,t.project_id,m.role FROM user_tokens t JOIN memberships m ON m.user_id=t.user_id AND m.project_id=t.project_id
    WHERE t.digest=? AND t.revoked_at IS NULL AND t.expires_at>?`).get(digest(token), now());
  if (!row) return null;
  const owner = { id: `user:${row.userId}`, tenant_id: row.tenant_id, project_id: row.project_id, scopes: 'read,send,manage', restrictions_json: '{}' };
  if (row.role === 'admin') return owner;
  if (!member) throw memberRefused();
  const scope = [row.userId, row.project_id];
  const mailboxIds: string[] = store.db.prepare('SELECT mailbox_id FROM mailbox_grants WHERE user_id=? AND project_id=?').all(...scope).map((grant) => grant.mailbox_id);
  const addresses: string[] = store.db.prepare(`SELECT m.address FROM mailbox_grants g JOIN mailboxes m ON m.id=g.mailbox_id WHERE g.user_id=? AND g.project_id=?
    UNION SELECT a.address FROM mailbox_grants g JOIN mailbox_aliases a ON a.mailbox_id=g.mailbox_id WHERE g.user_id=? AND g.project_id=?`).all(...scope, ...scope).map((item) => item.address.toLowerCase());
  return { ...owner, restrictions_json: JSON.stringify({ allowedSenders: addresses }), member: { userId: row.userId, mailboxIds } };
}

export function assertRoom(store: Postry, table: string, resource: keyof Limits, owner: KeyRow): void {
  const { count } = store.db.prepare(`SELECT count(*) AS count FROM ${table} WHERE tenant_id=? AND project_id=?`).get(owner.tenant_id, owner.project_id);
  if (count >= store.limits[resource]) throw limitReached(resource);
}

export function requireOwner(store: Postry, apiKey: string | undefined, scope: Scope, member = false): KeyRow {
  assertOpen(store);
  const owner = authenticate(store, apiKey, scope, member);
  if (!owner) throw Object.assign(new Error('unauthorized'), { statusCode: 401 });
  return owner;
}

export function openBodies(store: Postry, row: any, table: string, id: string = row.id, tenantId: string = row.tenant_id ?? row.tenantId, projectId: string = row.project_id ?? row.projectId): any {
  return { ...row,
    text: store.vault.open(row.text, encryptionContext(table, id, 'text_body', tenantId, projectId)),
    html: store.vault.open(row.html, encryptionContext(table, id, 'html_body', tenantId, projectId)) };
}

export function transaction<T>(store: Postry, work: () => T): T {
  store.db.exec('BEGIN IMMEDIATE');
  try {
    const result = work();
    store.db.exec('COMMIT');
    return result;
  } catch (error: any) { store.db.exec('ROLLBACK'); throw error; }
}

export function deleteOne(store: Postry, apiKey: string | undefined, scope: Scope, sql: string, value: unknown, resource: string) {
  const owner = requireOwner(store, apiKey, scope);
  if (!store.db.prepare(sql).run(owner.tenant_id, owner.project_id, String(value)).changes) throw Object.assign(new Error(`${resource} not found`), { statusCode: 404 });
  return { deleted: true };
}
