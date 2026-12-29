// Provider connections: the rules, shared by both backends. Each backend only stores rows.
// Tokens never leave this module unsealed and are never returned to callers.
import { createHash, randomUUID } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { checkImap, fetchNew, validateImapConnection, type ImapCursor, type Imported, type ImapSettings, type SyncOutcome } from './imap.js';
import { contentOf, type InboundContent } from './inbound-smtp.js';
import { accountAddress, authorization, exchangeCode, hashState, PROVIDERS, refreshMailTokens, refreshTokens, revokeToken, validateRedirectUri, type OAuthContext } from './oauth.js';
import { sendRaw, type SendResult } from './provider-send.js';
import { httpError } from './rules.js';
import { scanMessage, type ScanVerdict } from './mailbox-rules.js';
import type { Scanner } from '../types/common.js';
import { smtpTransportFor, validateSmtpConnection } from './smtp-connection.js';
import { checkSmtp } from './smtp-transport.js';
import { encryptionContext, type createVault } from './vault.js';
import type { ById, ConnectionProvider, ImapConnectionInput, Keyed, ProviderName, SmtpAuth, SmtpConnectionInput, SyncInput, SmtpConnectionOptions, SmtpTransport } from '../types/common.js';

const PENDING_MS = 10 * 60 * 1000;
// Refresh a little early so a token does not expire between this check and its use.
const EARLY_MS = 60_000;

export interface ConnectionOwner { tenantId: string; projectId: string }
export interface ConnectionRow { id: string; provider: ConnectionProvider; account: string | null; status: string; scopes: string; secret: string; createdAt: string }

type Maybe<T> = T | Promise<T>;
export interface ConnectionRepository {
  owner(apiKey: string | undefined, scope: 'read' | 'manage'): Maybe<ConnectionOwner>;
  insert(owner: ConnectionOwner, row: { id: string; provider: ConnectionProvider; secret: string; stateHash: string; expiresAt: string }): Maybe<void>;
  // Takes a live pending authorization exactly once.
  claim(owner: ConnectionOwner, stateHash: string, now: string): Maybe<ConnectionRow | undefined>;
  // Also removes any earlier connection of the same account.
  activate(owner: ConnectionOwner, id: string, row: { provider: ConnectionProvider; account: string; scopes: string; secret: string }): Maybe<void>;
  find(owner: ConnectionOwner, id: string): Maybe<ConnectionRow | undefined>;
  list(owner: ConnectionOwner): Maybe<ConnectionRow[]>;
  // Writes only if nobody replaced the secret meanwhile.
  update(owner: ConnectionOwner, id: string, previousSecret: string, row: { status: string; secret: string }): Maybe<void>;
  remove(owner: ConnectionOwner, id: string): Maybe<void>;
  removeExpired(owner: ConnectionOwner, now: string): Maybe<void>;
  hasMailbox(owner: ConnectionOwner, mailboxId: string): Maybe<boolean>;
  // Stores the message once per mailbox: a repeat is reported, not stored again.
  importMessage(owner: ConnectionOwner, message: ImportedMessage): Maybe<Exclude<Imported, 'skipped'>>;
}

export interface ImportedMessage { mailboxId: string; sourceHash: string; raw: Buffer; content: InboundContent; envelopeFrom: string | null; scan: ScanVerdict }

export interface ConnectionEnvironment { repository: ConnectionRepository; vault: ReturnType<typeof createVault>; oauth: OAuthContext; sending: boolean; smtp: SmtpConnectionOptions; scanner: Scanner | null }

const context = (id: string, { tenantId, projectId }: ConnectionOwner) => encryptionContext('provider_connections', id, 'secret', tenantId, projectId);
const seal = (env: ConnectionEnvironment, owner: ConnectionOwner, id: string, value: object) => env.vault.seal(JSON.stringify(value), context(id, owner));
const open = (env: ConnectionEnvironment, owner: ConnectionOwner, row: ConnectionRow): any => JSON.parse(env.vault.open(row.secret, context(row.id, owner)) as string);
const view = ({ id, provider, account, status, scopes, createdAt }: ConnectionRow) => ({ id, provider, account, status, scopes: scopes.split(' ').filter(Boolean), createdAt });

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
    const tokens = await exchangeCode(env.oauth, row.provider as ProviderName, { code, verifier, redirectUri });
    const account = await accountAddress(env.oauth, row.provider as ProviderName, tokens.accessToken);
    await env.repository.activate(owner, row.id, { provider: row.provider, account, scopes: tokens.scopes!,
      secret: seal(env, owner, row.id, { refreshToken: tokens.refreshToken, accessToken: tokens.accessToken, accessExpiresAt: tokens.expiresAt }) });
  } catch (error) {
    await env.repository.remove(owner, row.id);
    throw error;
  }
  return view((await env.repository.find(owner, row.id))!);
}

const checkSmtpServer = async (env: ConnectionEnvironment, settings: Parameters<typeof smtpTransportFor>[0], auth: SmtpAuth) => {
  const transport = await smtpTransportFor(settings, auth, env.smtp);
  await checkSmtp({ ...transport, host: transport.host! });
};

// Only a code travels back: never what the server said.
function unusable(protocol: 'SMTP' | 'IMAP', error: unknown): Error {
  const failure = error as { code?: string; authenticationFailed?: boolean };
  const code = failure.authenticationFailed ? 'AUTHENTICATION_FAILED' : failure.code ?? `${protocol}_UNREACHABLE`;
  return httpError(`the ${protocol} server could not be used (${code})`, code === `${protocol}_PRIVATE_HOST_BLOCKED` ? 400 : 502);
}

// A server the user already has credentials for. It is only stored after a successful sign-in.
async function addServer(env: ConnectionEnvironment, owner: ConnectionOwner, protocol: 'smtp' | 'imap',
  { address, settings, login }: ReturnType<typeof validateSmtpConnection> | ReturnType<typeof validateImapConnection>,
  check: (auth: SmtpAuth) => Promise<void>, extra: Record<string, unknown> = {}) {
  let secret: Record<string, unknown> = { ...settings, ...login, ...extra };
  let credential: { password: string } | { accessToken: string };
  if ('oauthProvider' in login) {
    const tokens = await refreshMailTokens(env.oauth, login.oauthProvider, login.refreshToken, protocol);
    secret = { ...secret, refreshToken: tokens.refreshToken ?? login.refreshToken, accessToken: tokens.accessToken, accessExpiresAt: tokens.expiresAt };
    credential = { accessToken: tokens.accessToken };
  } else credential = login;
  await check({ username: settings.username, ...credential }).catch((error) => { throw unusable(protocol === 'smtp' ? 'SMTP' : 'IMAP', error); });
  const id = randomUUID();
  await env.repository.insert(owner, { id, provider: protocol, stateHash: hashState(randomUUID()), expiresAt: new Date(Date.now() + PENDING_MS).toISOString(), secret: seal(env, owner, id, secret) });
  await env.repository.activate(owner, id, { provider: protocol, account: address, scopes: '', secret: seal(env, owner, id, secret) });
  return view((await env.repository.find(owner, id))!);
}

async function serverOwner(env: ConnectionEnvironment, apiKey: string | undefined) {
  const owner = await env.repository.owner(apiKey, 'manage');
  if (!env.vault.enabled) throw httpError('encryption must be configured to connect providers');
  return owner;
}

export async function addSmtpConnection(env: ConnectionEnvironment, input: SmtpConnectionInput) {
  const owner = await serverOwner(env, input?.apiKey);
  const server = validateSmtpConnection(input, env.smtp);
  return addServer(env, owner, 'smtp', server, (auth) => checkSmtpServer(env, server.settings, auth));
}

export async function addImapConnection(env: ConnectionEnvironment, input: ImapConnectionInput) {
  const owner = await serverOwner(env, input?.apiKey);
  const server = validateImapConnection(input, env.smtp);
  const mailboxId = String(input.mailboxId ?? '');
  if (!await env.repository.hasMailbox(owner, mailboxId)) throw httpError('mailbox not found', 404);
  return addServer(env, owner, 'imap', server, (auth) => checkImap(server.settings, auth, env.smtp), { mailboxId });
}

async function serverAuth(env: ConnectionEnvironment, owner: ConnectionOwner, row: ConnectionRow): Promise<{ secret: any; auth: SmtpAuth }> {
  if (row.status !== 'active') throw httpError('connection must be authorized again', 409);
  const secret = open(env, owner, row);
  const credential = secret.oauthProvider ? { accessToken: (await accessToken(env, owner, row.id)).token } : { password: secret.password };
  return { secret, auth: { username: secret.username, ...credential } };
}

// Copies new mail into the connection's mailbox. The server is only read.
export async function syncConnection(env: ConnectionEnvironment, { apiKey, id, limit = 50 }: SyncInput): Promise<SyncOutcome> {
  const owner = await env.repository.owner(apiKey, 'manage');
  if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw httpError('limit must be from 1 to 200');
  const row = await existing(env, owner, id);
  if (row.provider !== 'imap') throw httpError('only IMAP connections can be synchronized');
  const { secret, auth } = await serverAuth(env, owner, row);
  let cursor: ImapCursor | undefined = secret.cursor;
  // A failure of our own storage must not be reported as the server's.
  let local: unknown;
  try {
    return await fetchNew(secret as ImapSettings, auth, env.smtp, { cursor, limit, advance: (next) => { cursor = next; },
      consume: (raw) => importRaw(env, owner, secret.mailboxId, raw).catch((error) => { local = error; throw error; }) });
  } catch (error) {
    if (error === local) throw error;
    throw unusable('IMAP', error);
  } finally {
    // Read again: the sign-in may have rotated the tokens. A crash before this only means a repeat, which is deduplicated.
    const current = await env.repository.find(owner, row.id);
    if (current && cursor) await env.repository.update(owner, row.id, current.secret, { status: current.status, secret: seal(env, owner, row.id, { ...open(env, owner, current), cursor }) });
  }
}

async function importRaw(env: ConnectionEnvironment, owner: ConnectionOwner, mailboxId: string, raw: Buffer): Promise<Imported> {
  // A message that cannot be parsed is left on the server rather than blocking everything after it.
  const parsed = await simpleParser(raw).catch(() => undefined);
  if (!parsed) return 'skipped';
  return env.repository.importMessage(owner, { mailboxId, raw, sourceHash: createHash('sha256').update(raw).digest('hex'),
    content: contentOf(parsed), envelopeFrom: parsed.from?.value[0]?.address ?? null, scan: await scanMessage(env.scanner, raw) });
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
    const tokens = secret.oauthProvider ? await refreshMailTokens(env.oauth, secret.oauthProvider, secret.refreshToken, row.provider as 'smtp' | 'imap')
      : await refreshTokens(env.oauth, row.provider as ProviderName, secret.refreshToken);
    // Microsoft rotates the refresh token; Google keeps it and sends none.
    await env.repository.update(owner, row.id, row.secret, { status: 'active',
      secret: seal(env, owner, row.id, { ...secret, refreshToken: tokens.refreshToken ?? secret.refreshToken, accessToken: tokens.accessToken, accessExpiresAt: tokens.expiresAt }) });
    return { row, token: tokens.accessToken };
  } catch (error) {
    if ((error as { code?: string }).code !== 'invalid_grant') throw error;
    await env.repository.update(owner, row.id, row.secret, { status: 'revoked', secret: row.secret });
    throw httpError('connection must be authorized again', 409);
  }
}

// The account a sender address goes through, if one is connected.
export interface Route { provider: ConnectionProvider; account: string }

async function smtpTransportOf(env: ConnectionEnvironment, owner: ConnectionOwner, row: ConnectionRow): Promise<SmtpTransport> {
  const { secret, auth } = await serverAuth(env, owner, row);
  return smtpTransportFor(secret, auth, env.smtp);
}

type ProviderSend = (raw: string, beforeSend: () => Maybe<unknown>) => Promise<SendResult>;
const never = (kind: SendResult['kind'], reason: string): { provider: ProviderSend } => ({ provider: async () => ({ kind, reason }) });

// How to reach the account chosen when the message was accepted; never through any other path.
export async function connectionDelivery(env: ConnectionEnvironment, owner: ConnectionOwner, via: Route): Promise<{ provider: ProviderSend } | { transport: SmtpTransport }> {
  // Turning providerSending off also holds what was queued while it was on.
  if (!env.sending) return never('deferred', 'provider_sending_disabled');
  const row = (await env.repository.list(owner)).find((item) => item.provider === via.provider && item.account === via.account);
  if (!row) return never('rejected', 'connection_removed');
  // Nothing has left yet, so a failure here can be retried; the user may also authorize again meanwhile.
  try {
    if (via.provider === 'smtp') return { transport: await smtpTransportOf(env, owner, row) };
    const provider = via.provider as ProviderName;
    const { token } = await accessToken(env, owner, row.id);
    return { provider: async (raw, beforeSend) => { await beforeSend(); return sendRaw(env.oauth.fetch, provider, token, raw); } };
  } catch (error) {
    return (error as { code?: string }).code === 'SMTP_PRIVATE_HOST_BLOCKED' ? never('rejected', 'smtp_private_host') : never('deferred', 'connection_unavailable');
  }
}

// Asks the provider who the connection belongs to, refreshing the token on the way.
export async function verifyConnection(env: ConnectionEnvironment, { apiKey, id }: ById) {
  const owner = await env.repository.owner(apiKey, 'manage');
  const stored = await existing(env, owner, id);
  if (stored.provider === 'smtp') {
    const transport = await smtpTransportOf(env, owner, stored).catch(() => { throw httpError('connection could not be used', 409); });
    await checkSmtp({ ...transport, host: transport.host! }).catch((error) => { throw unusable('SMTP', error); });
  } else if (stored.provider === 'imap') {
    const { secret, auth } = await serverAuth(env, owner, stored);
    await checkImap(secret, auth, env.smtp).catch((error) => { throw unusable('IMAP', error); });
  } else {
    const { row, token } = await accessToken(env, owner, stored.id);
    if (await accountAddress(env.oauth, stored.provider, token) !== row.account) throw httpError('the provider reports a different account', 409);
  }
  return view(await existing(env, owner, id));
}

export async function removeConnection(env: ConnectionEnvironment, { apiKey, id }: ById) {
  const owner = await env.repository.owner(apiKey, 'manage');
  const row = await existing(env, owner, id);
  let revoked = false;
  // There is nothing to revoke on a mail server.
  if (row.status === 'active' && row.provider !== 'smtp' && row.provider !== 'imap') {
    // A secret that cannot be opened (lost key) must not stop the user from removing the connection.
    try { revoked = await revokeToken(env.oauth, row.provider as ProviderName, open(env, owner, row).refreshToken); } catch { /* reported as not revoked */ }
  }
  await env.repository.remove(owner, row.id);
  return { deleted: true, revoked };
}
