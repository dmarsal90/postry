// SQLite: users, their role in each project, the mailboxes a member may use and their tokens.
import { randomUUID } from 'node:crypto';
import { httpError } from '../rules.js';
import { badSignIn, hashPassword, newToken, SESSION_MS, signInLimiter, tokenExpiry, tooMany, TOKEN_PREFIX, validateEmail, validateName, validatePassword, validateRole, verifyPassword, type Role } from '../user-rules.js';
import { assertOpen, digest, now, transaction } from './context.js';
import type { Postry } from '../index.js';

interface Member { tenantId: string; projectId: string; userId: string }

function requireUser(store: Postry, tenantId: unknown, userId: unknown): void {
  if (!store.db.prepare('SELECT 1 FROM users WHERE id=? AND tenant_id=?').get(String(userId), String(tenantId))) throw httpError('user not found', 404);
}
function requireMembership(store: Postry, { tenantId, projectId, userId }: Member): Role {
  const row = store.db.prepare('SELECT role FROM memberships WHERE user_id=? AND tenant_id=? AND project_id=?').get(String(userId), String(tenantId), String(projectId));
  if (!row) throw httpError('the user is not a member of this project', 404);
  return row.role;
}

export async function createUser(store: Postry, { tenantId, email, name, password }: { tenantId: string; email: string; name: string; password?: string | null }) {
  assertOpen(store);
  const address = validateEmail(email);
  const label = validateName(name);
  const hash = password === undefined || password === null ? null : await hashPassword(validatePassword(password));
  const id = randomUUID();
  transaction(store, () => {
    if (!store.db.prepare('SELECT 1 FROM tenants WHERE id=?').get(String(tenantId))) throw httpError('tenant not found', 404);
    if (store.db.prepare('SELECT 1 FROM users WHERE tenant_id=? AND email=?').get(tenantId, address)) throw httpError('a user with this email already exists', 409);
    store.db.prepare('INSERT INTO users(id,tenant_id,email,name,password_hash,created_at) VALUES(?,?,?,?,?,?)').run(id, tenantId, address, label, hash, now());
  });
  return { id, tenantId, email: address, name: label };
}

export function listUsers(store: Postry, { tenantId }: { tenantId: string }) {
  assertOpen(store);
  return store.db.prepare('SELECT id,tenant_id AS tenantId,email,name,created_at AS createdAt FROM users WHERE tenant_id=? ORDER BY created_at,rowid').all(String(tenantId)).map((row) => ({ ...row }));
}

export function deleteUser(store: Postry, { tenantId, userId }: { tenantId: string; userId: string }) {
  assertOpen(store);
  if (!store.db.prepare('DELETE FROM users WHERE id=? AND tenant_id=?').run(String(userId), String(tenantId)).changes) throw httpError('user not found', 404);
  return { deleted: true };
}

export async function setPassword(store: Postry, { tenantId, userId, password }: { tenantId: string; userId: string; password: string | null }) {
  assertOpen(store);
  const hash = password === null ? null : await hashPassword(validatePassword(password));
  transaction(store, () => {
    requireUser(store, tenantId, userId);
    store.db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash, userId);
    // Whoever knew the old password is signed out.
    store.db.prepare('UPDATE user_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(now(), userId);
  });
  return { updated: true };
}

export function setMembership(store: Postry, { tenantId, projectId, userId, role }: Member & { role: Role | null }) {
  assertOpen(store);
  const wanted = validateRole(role);
  transaction(store, () => {
    requireUser(store, tenantId, userId);
    if (!store.db.prepare('SELECT 1 FROM projects WHERE tenant_id=? AND id=?').get(String(tenantId), String(projectId))) throw httpError('project not found', 404);
    // Removing the membership takes its mailbox access and tokens with it.
    if (!wanted) store.db.prepare('DELETE FROM memberships WHERE user_id=? AND project_id=?').run(userId, projectId);
    else store.db.prepare('INSERT INTO memberships(user_id,tenant_id,project_id,role) VALUES(?,?,?,?) ON CONFLICT(user_id,project_id) DO UPDATE SET role=excluded.role').run(userId, tenantId, projectId, wanted);
  });
  return { userId, projectId, role: wanted };
}

export function setMailboxAccess(store: Postry, { tenantId, projectId, userId, mailboxIds }: Member & { mailboxIds: string[] }) {
  assertOpen(store);
  if (!Array.isArray(mailboxIds) || mailboxIds.length > 100) throw httpError('mailboxIds must be a list of at most 100');
  const wanted = [...new Set(mailboxIds.map(String))];
  transaction(store, () => {
    requireMembership(store, { tenantId, projectId, userId });
    store.db.prepare('DELETE FROM mailbox_grants WHERE user_id=? AND project_id=?').run(userId, projectId);
    for (const id of wanted) {
      if (!store.db.prepare('SELECT 1 FROM mailboxes WHERE id=? AND tenant_id=? AND project_id=?').get(id, tenantId, projectId)) throw httpError('mailbox not found', 404);
      store.db.prepare('INSERT INTO mailbox_grants(user_id,tenant_id,project_id,mailbox_id) VALUES(?,?,?,?)').run(userId, tenantId, projectId, id);
    }
  });
  return { userId, projectId, mailboxIds: wanted };
}

function issue(store: Postry, { tenantId, projectId, userId }: Member, expiresAt: string) {
  const token = newToken();
  store.db.prepare('DELETE FROM user_tokens WHERE user_id=? AND expires_at<?').run(userId, now());
  store.db.prepare('INSERT INTO user_tokens(id,user_id,tenant_id,project_id,digest,expires_at,created_at) VALUES(?,?,?,?,?,?,?)')
    .run(randomUUID(), userId, tenantId, projectId, digest(token), expiresAt, now());
  return { token, expiresAt, userId };
}

export function createUserToken(store: Postry, { tenantId, projectId, userId, expiresAt }: Member & { expiresAt?: string }) {
  assertOpen(store);
  const until = tokenExpiry(expiresAt);
  return transaction(store, () => {
    const role = requireMembership(store, { tenantId, projectId, userId });
    return { ...issue(store, { tenantId, projectId, userId }, until), role };
  });
}

export function revokeUserTokens(store: Postry, { tenantId, userId }: { tenantId: string; userId: string }) {
  assertOpen(store);
  requireUser(store, tenantId, userId);
  return { revoked: store.db.prepare('UPDATE user_tokens SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL').run(now(), userId).changes as number };
}

export async function signIn(store: Postry, { projectId, email, password }: { projectId: string; email: string; password: string }) {
  assertOpen(store);
  const address = validateEmail(email);
  if (typeof password !== 'string' || !password || password.length > 200) throw badSignIn();
  const limiter = signInLimiter(store);
  const account = `${projectId}:${address}`;
  if (limiter.blocked(account)) throw tooMany();
  const user = store.db.prepare(`SELECT u.id AS userId,u.password_hash AS hash,m.tenant_id AS tenantId,m.role FROM users u JOIN memberships m ON m.user_id=u.id
    WHERE m.project_id=? AND u.email=?`).get(String(projectId), address);
  // Counted before the slow check, so that parallel guesses cannot slip under the limit.
  limiter.record(account);
  const { ok, replacement } = await verifyPassword(password, user?.hash ?? null);
  if (!ok) throw badSignIn();
  limiter.clear(account);
  return transaction(store, () => {
    // Read again: access may have been taken away while the password was being checked.
    const role = requireMembership(store, { tenantId: user.tenantId, projectId, userId: user.userId });
    // A password changed while this one was being checked must not leave a session behind.
    if (!store.db.prepare('SELECT 1 FROM users WHERE id=? AND password_hash=?').get(user.userId, user.hash)) throw badSignIn();
    if (replacement) store.db.prepare('UPDATE users SET password_hash=? WHERE id=? AND password_hash=?').run(replacement, user.userId, user.hash);
    return { ...issue(store, { tenantId: user.tenantId, projectId, userId: user.userId }, new Date(Date.now() + SESSION_MS).toISOString()), role };
  });
}

export function signOut(store: Postry, { apiKey }: { apiKey?: string } = {}) {
  assertOpen(store);
  if (typeof apiKey !== 'string' || !apiKey.startsWith(TOKEN_PREFIX) || !store.db.prepare('UPDATE user_tokens SET revoked_at=? WHERE digest=? AND revoked_at IS NULL').run(now(), digest(apiKey)).changes) {
    throw httpError('unauthorized', 401);
  }
  return { signedOut: true };
}
