// Users: validation, password hashing and the sign-in limit, shared by both backends.
import * as nodeCrypto from 'node:crypto';
import { failureLimiter, normalizeInstant } from './access.js';
import { httpError, validateAddress } from './rules.js';

export const TOKEN_PREFIX = 'ptru_';
export const SESSION_MS = 12 * 60 * 60 * 1000;
const TOKEN_MS = 30 * 86_400_000;
const MAX_TOKEN_MS = 365 * 86_400_000;
export type Role = 'admin' | 'member';

export const newToken = () => `${TOKEN_PREFIX}${nodeCrypto.randomBytes(32).toString('base64url')}`;
export const validateEmail = (value: unknown): string => validateAddress(value, 'email').toLowerCase();
export function validateName(value: unknown): string {
  if (typeof value !== 'string' || !value.trim() || value.length > 100 || /[\r\n]/.test(value)) throw httpError('name must be 1 to 100 characters');
  return value.trim();
}
export function validateRole(value: unknown): Role | null {
  if (value !== 'admin' && value !== 'member' && value !== null) throw httpError("role must be 'admin', 'member' or null");
  return value as Role | null;
}
export function validatePassword(value: unknown): string {
  if (typeof value !== 'string' || value.length < 12 || value.length > 200) throw httpError('password must be 12 to 200 characters');
  return value;
}
export function tokenExpiry(value: unknown): string {
  const given = normalizeInstant(value, 'expiresAt');
  if (given && (Date.parse(given) <= Date.now() || Date.parse(given) > Date.now() + MAX_TOKEN_MS)) throw httpError('expiresAt must be in the next 365 days');
  return given ?? new Date(Date.now() + TOKEN_MS).toISOString();
}

// OWASP Password Storage Cheat Sheet minimums. Argon2id needs Node 24.7; older versions use scrypt.
const argon2 = (nodeCrypto as { argon2?: (algorithm: string, parameters: object, callback: (error: Error | null, key: Buffer) => void) => void }).argon2;
const CURRENT = argon2 ? 'argon2id$19456$2$1' : 'scrypt$131072$8$1';

function derive(password: string, scheme: string, salt: Buffer): Promise<Buffer> {
  const [algorithm, first, second, third] = scheme.split('$');
  return new Promise<Buffer>((resolve, reject) => {
    const done = (error: Error | null, key: Buffer) => (error ? reject(error) : resolve(key));
    if (algorithm === 'scrypt') nodeCrypto.scrypt(password, salt, 32, { N: Number(first), r: Number(second), p: Number(third), maxmem: 256 * 1024 * 1024 }, done);
    else if (argon2) argon2('argon2id', { message: password, nonce: salt, memory: Number(first), passes: Number(second), parallelism: Number(third), tagLength: 32 }, done);
    else reject(httpError('this password was stored with Argon2id and needs Node 24.7 or later', 503));
  });
}

// Each derivation holds a lot of memory, so only a few run at once.
let hashing = 0;
async function bounded<T>(work: () => Promise<T>): Promise<T> {
  if (hashing >= 4) throw httpError('too many sign-ins in progress', 429);
  hashing += 1;
  try { return await work(); }
  finally { hashing -= 1; }
}

const encode = async (password: string): Promise<string> => {
  const salt = nodeCrypto.randomBytes(16);
  return `${CURRENT}$${salt.toString('base64')}$${(await derive(password, CURRENT, salt)).toString('base64')}`;
};
export const hashPassword = (password: string): Promise<string> => bounded(() => encode(password));

// `replacement` is set when a correct password was stored with older settings than this process uses.
export function verifyPassword(password: string, stored: string | null): Promise<{ ok: boolean; replacement?: string }> {
  return bounded(async () => {
    // Without a hash the same work is still done, so the answer time does not say whether the account exists.
    if (!stored) { await encode(password); return { ok: false }; }
    const parts = stored.split('$');
    const scheme = parts.slice(0, 4).join('$');
    const expected = Buffer.from(parts[5]!, 'base64');
    const actual = await derive(password, scheme, Buffer.from(parts[4]!, 'base64'));
    if (actual.length !== expected.length || !nodeCrypto.timingSafeEqual(actual, expected)) return { ok: false };
    return scheme === CURRENT ? { ok: true } : { ok: true, replacement: await encode(password) };
  });
}

const limiters = new WeakMap<object, ReturnType<typeof failureLimiter>>();
// Per account, in memory and per process. Ten failures lock that account for the rest of the minute.
export function signInLimiter(store: object) {
  let limiter = limiters.get(store);
  if (!limiter) limiters.set(store, limiter = failureLimiter(10));
  return limiter;
}
export const tooMany = () => httpError('too many failed sign-ins for this account', 429);
export const badSignIn = () => httpError('email or password is wrong', 401);
