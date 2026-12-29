// PostgreSQL: users, their role in each project, the mailboxes a member may use and their tokens.
import { randomUUID } from 'node:crypto';
import type { Queryable } from 'pg';
import { httpError } from '../rules.js';
import { badSignIn, hashPassword, newToken, SESSION_MS, signInLimiter, tokenExpiry, tooMany, TOKEN_PREFIX, validateEmail, validateName, validatePassword, validateRole, verifyPassword, type Role } from '../user-rules.js';
import { keyDigest, transaction } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

interface Member { tenantId: string; projectId: string; userId: string }

async function requireUser(db: Queryable, tenantId: unknown, userId: unknown): Promise<void> {
  if (!(await db.query('SELECT 1 FROM postry_users WHERE id=$1 AND tenant_id=$2', [String(userId), String(tenantId)])).rowCount) throw httpError('user not found', 404);
}
async function requireMembership(db: Queryable, { tenantId, projectId, userId }: Member): Promise<Role> {
  const { rows: [row] } = await db.query('SELECT role FROM postry_memberships WHERE user_id=$1 AND tenant_id=$2 AND project_id=$3', [String(userId), String(tenantId), String(projectId)]);
  if (!row) throw httpError('the user is not a member of this project', 404);
  return row.role;
}

export async function createUser(store: PostgresStore, { tenantId, email, name, password }: { tenantId: string; email: string; name: string; password?: string | null }) {
  const address = validateEmail(email);
  const label = validateName(name);
  const hash = password === undefined || password === null ? null : await hashPassword(validatePassword(password));
  const id = randomUUID();
  if (!(await store.pool.query('SELECT 1 FROM postry_tenants WHERE id=$1', [String(tenantId)])).rowCount) throw httpError('tenant not found', 404);
  const added = await store.pool.query('INSERT INTO postry_users(id,tenant_id,email,name,password_hash) VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id,email) DO NOTHING', [id, tenantId, address, label, hash]);
  if (!added.rowCount) throw httpError('a user with this email already exists', 409);
  return { id, tenantId, email: address, name: label };
}

export async function listUsers(store: PostgresStore, { tenantId }: { tenantId: string }) {
  const { rows } = await store.pool.query('SELECT id,tenant_id AS "tenantId",email,name,created_at AS "createdAt" FROM postry_users WHERE tenant_id=$1 ORDER BY created_at,id', [String(tenantId)]);
  return rows;
}

export async function deleteUser(store: PostgresStore, { tenantId, userId }: { tenantId: string; userId: string }) {
  if (!(await store.pool.query('DELETE FROM postry_users WHERE id=$1 AND tenant_id=$2', [String(userId), String(tenantId)])).rowCount) throw httpError('user not found', 404);
  return { deleted: true };
}

export async function setPassword(store: PostgresStore, { tenantId, userId, password }: { tenantId: string; userId: string; password: string | null }) {
  const hash = password === null ? null : await hashPassword(validatePassword(password));
  await transaction(store, async (client) => {
    await requireUser(client, tenantId, userId);
    await client.query('UPDATE postry_users SET password_hash=$2 WHERE id=$1', [userId, hash]);
    // Whoever knew the old password is signed out.
    await client.query('UPDATE postry_user_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL', [userId]);
  });
  return { updated: true };
}

export async function setMembership(store: PostgresStore, { tenantId, projectId, userId, role }: Member & { role: Role | null }) {
  const wanted = validateRole(role);
  await transaction(store, async (client) => {
    await requireUser(client, tenantId, userId);
    if (!(await client.query('SELECT 1 FROM postry_projects WHERE tenant_id=$1 AND id=$2', [String(tenantId), String(projectId)])).rowCount) throw httpError('project not found', 404);
    // Removing the membership takes its mailbox access and tokens with it.
    if (!wanted) await client.query('DELETE FROM postry_memberships WHERE user_id=$1 AND project_id=$2', [userId, projectId]);
    else await client.query('INSERT INTO postry_memberships(user_id,tenant_id,project_id,role) VALUES($1,$2,$3,$4) ON CONFLICT(user_id,project_id) DO UPDATE SET role=excluded.role', [userId, tenantId, projectId, wanted]);
  });
  return { userId, projectId, role: wanted };
}

export async function setMailboxAccess(store: PostgresStore, { tenantId, projectId, userId, mailboxIds }: Member & { mailboxIds: string[] }) {
  if (!Array.isArray(mailboxIds) || mailboxIds.length > 100) throw httpError('mailboxIds must be a list of at most 100');
  const wanted = [...new Set(mailboxIds.map(String))];
  await transaction(store, async (client) => {
    await requireMembership(client, { tenantId, projectId, userId });
    await client.query('DELETE FROM postry_mailbox_grants WHERE user_id=$1 AND project_id=$2', [userId, projectId]);
    for (const id of wanted) {
      if (!(await client.query('SELECT 1 FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3', [id, tenantId, projectId])).rowCount) throw httpError('mailbox not found', 404);
      await client.query('INSERT INTO postry_mailbox_grants(user_id,tenant_id,project_id,mailbox_id) VALUES($1,$2,$3,$4)', [userId, tenantId, projectId, id]);
    }
  });
  return { userId, projectId, mailboxIds: wanted };
}

async function issue(db: Queryable, { tenantId, projectId, userId }: Member, expiresAt: string) {
  const token = newToken();
  await db.query('DELETE FROM postry_user_tokens WHERE user_id=$1 AND expires_at<clock_timestamp()', [userId]);
  await db.query('INSERT INTO postry_user_tokens(id,user_id,tenant_id,project_id,digest,expires_at) VALUES($1,$2,$3,$4,$5,$6)', [randomUUID(), userId, tenantId, projectId, keyDigest(token), expiresAt]);
  return { token, expiresAt, userId };
}

export async function createUserToken(store: PostgresStore, { tenantId, projectId, userId, expiresAt }: Member & { expiresAt?: string }) {
  const until = tokenExpiry(expiresAt);
  return transaction(store, async (client) => {
    const role = await requireMembership(client, { tenantId, projectId, userId });
    return { ...await issue(client, { tenantId, projectId, userId }, until), role };
  });
}

export async function revokeUserTokens(store: PostgresStore, { tenantId, userId }: { tenantId: string; userId: string }) {
  await requireUser(store.pool, tenantId, userId);
  const result = await store.pool.query('UPDATE postry_user_tokens SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL', [userId]);
  return { revoked: result.rowCount ?? 0 };
}

export async function signIn(store: PostgresStore, { projectId, email, password }: { projectId: string; email: string; password: string }) {
  const address = validateEmail(email);
  if (typeof password !== 'string' || !password || password.length > 200) throw badSignIn();
  const limiter = signInLimiter(store);
  const account = `${projectId}:${address}`;
  if (limiter.blocked(account)) throw tooMany();
  // Counted before the slow check, so that parallel guesses cannot slip under the limit.
  limiter.record(account);
  const { rows: [user] } = await store.pool.query(`SELECT u.id AS "userId",u.password_hash AS hash,m.tenant_id AS "tenantId" FROM postry_users u
    JOIN postry_memberships m ON m.user_id=u.id WHERE m.project_id=$1 AND u.email=$2`, [String(projectId), address]);
  const { ok, replacement } = await verifyPassword(password, user?.hash ?? null);
  if (!ok) throw badSignIn();
  limiter.clear(account);
  return transaction(store, async (client) => {
    // Read again: access may have been taken away while the password was being checked.
    const role = await requireMembership(client, { tenantId: user.tenantId, projectId, userId: user.userId });
    // A password changed while this one was being checked must not leave a session behind. The lock holds off a change until the token exists.
    if (!(await client.query('SELECT 1 FROM postry_users WHERE id=$1 AND password_hash=$2 FOR UPDATE', [user.userId, user.hash])).rowCount) throw badSignIn();
    if (replacement) await client.query('UPDATE postry_users SET password_hash=$2 WHERE id=$1 AND password_hash=$3', [user.userId, replacement, user.hash]);
    return { ...await issue(client, { tenantId: user.tenantId, projectId, userId: user.userId }, new Date(Date.now() + SESSION_MS).toISOString()), role };
  });
}

export async function signOut(store: PostgresStore, { apiKey }: { apiKey?: string } = {}) {
  if (typeof apiKey !== 'string' || !apiKey.startsWith(TOKEN_PREFIX) ||
      !(await store.pool.query('UPDATE postry_user_tokens SET revoked_at=clock_timestamp() WHERE digest=$1 AND revoked_at IS NULL', [keyDigest(apiKey)])).rowCount) {
    throw httpError('unauthorized', 401);
  }
  return { signedOut: true };
}
