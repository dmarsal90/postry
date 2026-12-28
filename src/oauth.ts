// OAuth 2.0 authorization code flow with PKCE for the supported mail providers. No storage here.
// Errors carry a short provider code at most: never a response body, a code or a token.
import { createHash, randomBytes } from 'node:crypto';
import type { OAuthClients, ProviderName } from '../types/common.js';

const TIMEOUT_MS = 10_000;

interface Provider {
  authorizeUrl: (tenant: string) => string;
  tokenUrl: (tenant: string) => string;
  revokeUrl?: string;
  profileUrl: string;
  account: (profile: any) => unknown;
  scopes: string[];
  // Scopes the grant must contain: a user may untick some on the consent screen.
  required: string[];
  parameters: Record<string, string>;
}

const GOOGLE_SCOPES = ['https://www.googleapis.com/auth/gmail.send', 'https://www.googleapis.com/auth/gmail.metadata'];
const microsoftUrl = (tenant: string, path: string) => `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/${path}`;

export const PROVIDERS: Record<ProviderName, Provider> = {
  google: {
    authorizeUrl: () => 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: () => 'https://oauth2.googleapis.com/token',
    revokeUrl: 'https://oauth2.googleapis.com/revoke',
    profileUrl: 'https://gmail.googleapis.com/gmail/v1/users/me/profile',
    account: (profile) => profile?.emailAddress,
    scopes: GOOGLE_SCOPES,
    required: GOOGLE_SCOPES,
    // Without both, Google may answer without a refresh token.
    parameters: { access_type: 'offline', prompt: 'consent' },
  },
  microsoft: {
    authorizeUrl: (tenant) => microsoftUrl(tenant, 'authorize'),
    tokenUrl: (tenant) => microsoftUrl(tenant, 'token'),
    profileUrl: 'https://graph.microsoft.com/v1.0/me',
    account: (profile) => profile?.mail ?? profile?.userPrincipalName,
    scopes: ['offline_access', 'User.Read', 'Mail.Send'],
    required: ['User.Read', 'Mail.Send'],
    parameters: { response_mode: 'query', prompt: 'select_account' },
  },
};

const failure = (message: string, statusCode: number, code?: string) => Object.assign(new Error(message), { statusCode, ...(code ? { code } : {}) });
export const hashState = (state: string): string => createHash('sha256').update(state).digest('hex');
const random = () => randomBytes(32).toString('base64url');

export function validateOAuthClients(input: unknown): OAuthClients {
  if (input === undefined || input === null) return {};
  if (typeof input !== 'object' || Array.isArray(input)) throw new TypeError('oauth must be an object');
  for (const [name, client] of Object.entries(input as Record<string, any>)) {
    if (!Object.hasOwn(PROVIDERS, name)) throw new TypeError(`unknown oauth provider: ${name}`);
    const unknown = Object.keys(client ?? {}).find((key) => !['clientId', 'clientSecret', 'tenant'].includes(key));
    if (unknown) throw new TypeError(`unknown oauth.${name} option: ${unknown}`);
    if (typeof client?.clientId !== 'string' || !client.clientId) throw new TypeError(`oauth.${name}.clientId is required`);
    if (client.clientSecret !== undefined && typeof client.clientSecret !== 'string') throw new TypeError(`oauth.${name}.clientSecret must be a string`);
    if (client.tenant !== undefined && !/^[A-Za-z0-9.-]{1,100}$/.test(client.tenant)) throw new TypeError(`oauth.${name}.tenant is invalid`);
  }
  return input as OAuthClients;
}

export function validateRedirectUri(value: unknown): string {
  let url: URL | null = null;
  try { url = typeof value === 'string' && value.length <= 500 ? new URL(value) : null; } catch { /* reported below */ }
  const loopback = url?.protocol === 'http:' && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname);
  if (!url || (url.protocol !== 'https:' && !loopback) || url.username || url.password || url.hash) {
    throw failure('redirectUri must be https, or http on loopback, without credentials or fragment', 400);
  }
  return value as string;
}

export interface OAuthContext { clients: OAuthClients; fetch: typeof fetch }

function clientOf({ clients }: OAuthContext, provider: ProviderName) {
  const client = clients[provider];
  if (!client) throw failure(`${provider} is not configured`, 400);
  return { ...client, tenant: client.tenant ?? 'common' };
}

export function authorization(context: OAuthContext, provider: ProviderName, redirectUri: string) {
  const { clientId, tenant } = clientOf(context, provider);
  const { authorizeUrl, scopes, parameters } = PROVIDERS[provider];
  const state = random();
  const verifier = random();
  const url = new URL(authorizeUrl(tenant));
  url.search = String(new URLSearchParams({ client_id: clientId, redirect_uri: redirectUri, response_type: 'code', scope: scopes.join(' '), state,
    code_challenge: createHash('sha256').update(verifier).digest('base64url'), code_challenge_method: 'S256', ...parameters }));
  return { state, verifier, url: url.href };
}

async function call(context: OAuthContext, url: string, init: RequestInit): Promise<{ status: number; ok: boolean; body: any }> {
  try {
    const response = await context.fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
    const text = await response.text();
    let body: unknown = null;
    try { body = JSON.parse(text); } catch { /* some endpoints answer with nothing */ }
    return { status: response.status, ok: response.ok, body };
  } catch {
    throw failure('the provider could not be reached', 502, 'provider_unreachable');
  }
}

export interface Tokens { accessToken: string; refreshToken: string | undefined; expiresAt: number; scopes: string | undefined }

async function token(context: OAuthContext, provider: ProviderName, grant: Record<string, string>): Promise<Tokens> {
  const { clientId, clientSecret, tenant } = clientOf(context, provider);
  const { ok, body } = await call(context, PROVIDERS[provider].tokenUrl(tenant), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: String(new URLSearchParams({ client_id: clientId, ...(clientSecret ? { client_secret: clientSecret } : {}), ...grant })) });
  if (!ok || typeof body?.access_token !== 'string') {
    const code = typeof body?.error === 'string' && /^[a-z_]{1,40}$/.test(body.error) ? body.error : 'token_request_failed';
    throw failure(`the provider refused the token request (${code})`, 502, code);
  }
  return { accessToken: body.access_token, refreshToken: typeof body.refresh_token === 'string' ? body.refresh_token : undefined,
    expiresAt: Date.now() + (Number(body.expires_in) || 0) * 1000, scopes: typeof body.scope === 'string' ? body.scope : undefined };
}

export async function exchangeCode(context: OAuthContext, provider: ProviderName, { code, verifier, redirectUri }: { code: string; verifier: string; redirectUri: string }) {
  const tokens = await token(context, provider, { grant_type: 'authorization_code', code, code_verifier: verifier, redirect_uri: redirectUri });
  const granted = (tokens.scopes ?? '').toLowerCase().split(' ').map((scope) => scope.replace('https://graph.microsoft.com/', ''));
  if (PROVIDERS[provider].required.some((scope) => !granted.includes(scope.toLowerCase()))) throw failure('the requested permissions were not all granted', 400, 'insufficient_scope');
  if (!tokens.refreshToken) throw failure('the provider returned no refresh token', 502, 'missing_refresh_token');
  return { ...tokens, refreshToken: tokens.refreshToken };
}

export const refreshTokens = (context: OAuthContext, provider: ProviderName, refreshToken: string) => token(context, provider, { grant_type: 'refresh_token', refresh_token: refreshToken });

// For SMTP the user brings their own refresh token. Microsoft issues one access token per resource, so the scope is named.
const MAIL_SCOPES = { smtp: 'https://outlook.office.com/SMTP.Send', imap: 'https://outlook.office.com/IMAP.AccessAsUser.All' };
// Microsoft issues a token for one mail protocol at a time; Google keeps the scopes of the refresh token.
export const refreshMailTokens = (context: OAuthContext, provider: ProviderName, refreshToken: string, protocol: 'smtp' | 'imap') => token(context, provider,
  { grant_type: 'refresh_token', refresh_token: refreshToken, ...(provider === 'microsoft' ? { scope: `${MAIL_SCOPES[protocol]} offline_access` } : {}) });

export async function accountAddress(context: OAuthContext, provider: ProviderName, accessToken: string): Promise<string> {
  const { profileUrl, account } = PROVIDERS[provider];
  const { ok, status, body } = await call(context, profileUrl, { headers: { authorization: `Bearer ${accessToken}` } });
  const address = ok ? account(body) : undefined;
  if (typeof address !== 'string' || !address.includes('@') || address.length > 320) {
    throw failure('the provider did not say which account was authorized', 502, status === 401 ? 'unauthorized' : 'profile_unavailable');
  }
  return address.toLowerCase();
}

// True when the provider confirmed it; false when it offers no way (Microsoft) or could not be asked.
export async function revokeToken(context: OAuthContext, provider: ProviderName, refreshToken: string): Promise<boolean> {
  const { revokeUrl } = PROVIDERS[provider];
  if (!revokeUrl) return false;
  try {
    return (await call(context, revokeUrl, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: String(new URLSearchParams({ token: refreshToken })) })).ok;
  } catch {
    return false;
  }
}
