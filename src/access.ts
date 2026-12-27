// Authorization and resource rules shared by both backends.
import type { Limits } from '../types/common.js';

interface CountedSession { remoteAddress: string; postryCounted?: boolean }

export const SCOPES: string[] = ['read', 'send', 'manage'];
export const DEFAULT_LIMITS: Required<Limits> = { domains: 100, mailboxes: 1000, aliases: 5000, drafts: 1000, templates: 1000, storedBytes: 1024 ** 3 };
export const REVALIDATE_AFTER_MS = 24 * 60 * 60 * 1000;
export const REVALIDATE_MISSES = 3;

const fail = (message: string, statusCode: number) => Object.assign(new Error(message), { statusCode });
export const forbidden = (scope: string) => fail(`API key lacks the ${scope} scope`, 403);
export const limitReached = (resource: string) => fail(`${resource} limit reached for this project`, 429);

export function normalizeLimits(limits: Limits = {}): Required<Limits> {
  const merged = { ...DEFAULT_LIMITS, ...limits };
  for (const [name, value] of Object.entries(merged)) {
    if (!Object.hasOwn(DEFAULT_LIMITS, name) || !Number.isSafeInteger(value) || value < 1) throw new RangeError(`limits.${name} is invalid`);
  }
  return merged;
}

export function normalizeScopes(scopes: readonly string[] = SCOPES): string {
  if (!Array.isArray(scopes) || !scopes.length || scopes.some((scope) => !SCOPES.includes(scope))) throw fail(`scopes must be a list of ${SCOPES.join(', ')}`, 400);
  return [...new Set(scopes)].join(',');
}

// Stored as UTC ISO so that textual and temporal order agree.
export function normalizeInstant(value: unknown, field: string): string | null {
  if (value === null || value === undefined) return null;
  const time = typeof value === 'string' ? Date.parse(value) : NaN;
  if (!Number.isFinite(time)) throw fail(`${field} must be a valid date`, 400);
  return new Date(time).toISOString();
}

// Caps simultaneous SMTP sessions per source address.
export function connectionLimiter(maxPerIp: number) {
  if (!Number.isInteger(maxPerIp) || maxPerIp < 1 || maxPerIp > 1000) throw fail('maxConnectionsPerIp is invalid', 400);
  const open = new Map<string, number>();
  return {
    admit(session: CountedSession) {
      const count = open.get(session.remoteAddress) ?? 0;
      if (count >= maxPerIp) return false;
      open.set(session.remoteAddress, count + 1);
      session.postryCounted = true;
      return true;
    },
    release(session: CountedSession) {
      if (!session.postryCounted) return;
      session.postryCounted = false;
      const count = (open.get(session.remoteAddress) ?? 1) - 1;
      if (count > 0) open.set(session.remoteAddress, count);
      else open.delete(session.remoteAddress);
    },
  };
}
