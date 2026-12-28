// Provider connections: the rules, shared by both backends. Each backend only stores rows.
// Tokens never leave this module unsealed and are never returned to callers.
import { randomUUID } from 'node:crypto';
import { accountAddress, authorization, exchangeCode, hashState, PROVIDERS, refreshTokens, revokeToken, validateRedirectUri, type OAuthContext } from './oauth.js';
import { sendRaw, type SendResult } from './provider-send.js';
import { httpError } from './rules.js';
import { encryptionContext, type createVault } from './vault.js';
import type { ById, Keyed, ProviderName } from '../types/common.js';

const PENDING_MS = 10 * 60 * 1000;
// Refresh a little early so a token does not expire between this check and its use.
const EARLY_MS = 60_000;

export interface ConnectionOwner { tenantId: string; projectId: string }
export interface ConnectionRow { id: string; provider: ProviderName; account: string | null; status: string; scopes: string; secret: string; createdAt: string }

type Maybe<T> = T | Promise<T>;
export interface ConnectionRepository {
  owner(apiKey: string | undefined, scope: 'read' | 'manage'): Maybe<ConnectionOwner>;
  insert(owner: ConnectionOwner, row: { id: string; provider: ProviderName; secret: string; stateHash: string; expiresAt: string }): Maybe<void>;
  // Takes a live pending authorization exactly once.
  claim(owner: ConnectionOwner, stateHash: string, now: string): Maybe<ConnectionRow | undefined>;
  // Also removes any earlier connection of the same account.
  activate(owner: ConnectionOwner, id: string, row: { provider: ProviderName; account: string; scopes: string; secret: string }): Maybe<void>;
  find(owner: ConnectionOwner, id: string): Maybe<ConnectionRow | undefined>;
  list(owner: ConnectionOwner): Maybe<ConnectionRow[]>;
  // Writes only if nobody replaced the secret meanwhile.
  update(owner: ConnectionOwner, id: string, previousSecret: string, row: { status: string; secret: string }): Maybe<void>;
  remove(owner: ConnectionOwner, id: string): Maybe<void>;
  removeExpired(owner: ConnectionOwner, now: string): Maybe<void>;
}

export interface ConnectionEnvironment { repository: ConnectionRepository; vault: ReturnType<typeof createVault>; oauth: OAuthContext; sending: boolean }

const context = (id: string, { tenantId, projectId }: ConnectionOwner) => encryptionContext('provider_connections', id, 'secret', tenantId, projectId);
const seal = (env: ConnectionEnvironment, owner: ConnectionOwner, id: string, value: object) => env.vault.seal(JSON.stringify(value), context(id, owner));
const open = (env: ConnectionEnvironment, owner: ConnectionOwner, row: ConnectionRow): any => JSON.parse(env.vault.open(row.secret, context(row.id, owner)) as string);
const view = ({ id, provider, account, status, scopes, createdAt }: ConnectionRow) => ({ id, provider, account, status, scopes: scopes.split(' '), createdAt });

export async function startConnection(env: ConnectionEnvironment, { apiKey, provider, redirectUri }: Keyed & { provider?: ProviderName; redirectUri?: string }) {
  const owner = await env.repository.owner(apiKey, 'manage');
  if (typeof provider !== 'string' || !Object.hasOwn(PROVIDERS, provider)) throw httpError('provider must be google or microsoft');
  // Tokens open a mailbox; they are never written in clear.
  if (!env.vault.enabled) throw httpError('encryption must be configured to connect providers');
  const uri = validateRedirectUri(redirectUri);
  const request = authorization(env.oauth, provider, uri);
  const id = randomUUID();
  const expiresAt = new Date(Date.now() + PENDING_MS).toISOString();
  await env.repository.removeExpired(owner, new Date().toISOString());
  await env.repository.insert(owner, { id, provider, stateHash: hashState(request.state), expiresAt, secret: seal(env, owner, id, { verifier: request.verifier, redirectUri: uri }) });
  return { id, authorizationUrl: request.url, expiresAt };
}

export async function completeConnection(env: ConnectionEnvironment, { apiKey, state, code }: Keyed & { state?: string; code?: string }) {
  const owner = await env.repository.owner(apiKey, 'manage');
  if (typeof state !== 'string' || !state || typeof code !== 'string' || !code || code.length > 4096) throw httpError('state and code are required');
  const row = await env.repository.claim(owner, hashState(state), new Date().toISOString());
  if (!row) throw httpError('authorization request not found or expired', 404);
  try {
    const { verifier, redirectUri } = open(env, owner, row);
    const tokens = await exchangeCode(env.oauth, row.provider, { code, verifier, redirectUri });
    const account = await accountAddress(env.oauth, row.provider, tokens.accessToken);
    await env.repository.activate(owner, row.id, { provider: row.provider, account, scopes: tokens.scopes!,
      secret: seal(env, owner, row.id, { refreshToken: tokens.refreshToken, accessToken: tokens.accessToken, accessExpiresAt: tokens.expiresAt }) });
  } catch (error) {
    await env.repository.remove(owner, row.id);
    throw error;
  }
  return view((await env.repository.find(owner, row.id))!);
}

export async function listConnections(env: ConnectionEnvironment, { apiKey }: Keyed = {}) {
  return (await env.repository.list(await env.repository.owner(apiKey, 'read'))).map(view);
}

async function existing(env: ConnectionEnvironment, owner: ConnectionOwner, id: unknown): Promise<ConnectionRow> {
  const row = await env.repository.find(owner, String(id));
  if (!row) throw httpError('connection not found', 404);
  return row;
}

// A usable access token, refreshed when needed. A refused refresh token marks the connection as revoked.
export async function accessToken(env: ConnectionEnvironment, owner: ConnectionOwner, id: string): Promise<{ row: ConnectionRow; token: string }> {
  const row = await existing(env, owner, id);
  if (row.status !== 'active') throw httpError('connection must be authorized again', 409);
  const secret = open(env, owner, row);
  if (secret.accessExpiresAt - EARLY_MS > Date.now()) return { row, token: secret.accessToken };
  try {
    const tokens = await refreshTokens(env.oauth, row.provider, secret.refreshToken);
    // Microsoft rotates the refresh token; Google keeps it and sends none.
    await env.repository.update(owner, row.id, row.secret, { status: 'active',
      secret: seal(env, owner, row.id, { refreshToken: tokens.refreshToken ?? secret.refreshToken, accessToken: tokens.accessToken, accessExpiresAt: tokens.expiresAt }) });
    return { row, token: tokens.accessToken };
  } catch (error) {
    if ((error as { code?: string }).code !== 'invalid_grant') throw error;
    await env.repository.update(owner, row.id, row.secret, { status: 'revoked', secret: row.secret });
    throw httpError('connection must be authorized again', 409);
  }
}

// The account a sender address goes through, if one is connected.
export interface Route { provider: ProviderName; account: string }

// Sends through the account chosen when the message was accepted; never through any other path.
export async function sendThroughConnection(env: ConnectionEnvironment, owner: ConnectionOwner, via: Route, raw: string, beforeSend: () => Maybe<unknown>): Promise<SendResult> {
  // Turning providerSending off also holds what was queued while it was on.
  if (!env.sending) return { kind: 'deferred', reason: 'provider_sending_disabled' };
  const row = (await env.repository.list(owner)).find((item) => item.provider === via.provider && item.account === via.account);
  if (!row) return { kind: 'rejected', reason: 'connection_removed' };
  let token: string;
  // Nothing has left yet, so any failure here can be retried; the user may also authorize again meanwhile.
  try { ({ token } = await accessToken(env, owner, row.id)); } catch { return { kind: 'deferred', reason: 'connection_unavailable' }; }
  await beforeSend();
  return sendRaw(env.oauth.fetch, via.provider, token, raw);
}

// Asks the provider who the connection belongs to, refreshing the token on the way.
export async function verifyConnection(env: ConnectionEnvironment, { apiKey, id }: ById) {
  const owner = await env.repository.owner(apiKey, 'manage');
  const { row, token } = await accessToken(env, owner, String(id));
  if (await accountAddress(env.oauth, row.provider, token) !== row.account) throw httpError('the provider reports a different account', 409);
  return view(await existing(env, owner, id));
}

export async function removeConnection(env: ConnectionEnvironment, { apiKey, id }: ById) {
  const owner = await env.repository.owner(apiKey, 'manage');
  const row = await existing(env, owner, id);
  let revoked = false;
  if (row.status === 'active') {
    // A secret that cannot be opened (lost key) must not stop the user from removing the connection.
    try { revoked = await revokeToken(env.oauth, row.provider, open(env, owner, row).refreshToken); } catch { /* reported as not revoked */ }
  }
  await env.repository.remove(owner, row.id);
  return { deleted: true, revoked };
}
