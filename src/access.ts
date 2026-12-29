// Authorization and resource rules shared by both backends.
import { BlockList, isIP } from 'node:net';
import type { KeyRestrictions, Limits } from '../types/common.js';

interface CountedSession { remoteAddress: string; postryCounted?: boolean }

export const SCOPES: string[] = ['read', 'send', 'manage'];
export const DEFAULT_LIMITS: Required<Limits> = { domains: 100, mailboxes: 1000, aliases: 5000, drafts: 1000, templates: 1000, rules: 100, forwardings: 100, storedBytes: 1024 ** 3 };
export const REVALIDATE_AFTER_MS = 24 * 60 * 60 * 1000;
export const REVALIDATE_MISSES = 3;

const fail = (message: string, statusCode: number) => Object.assign(new Error(message), { statusCode });
export const forbidden = (scope: string) => fail(`API key lacks the ${scope} scope`, 403);
export interface MemberAccess { userId: string; mailboxIds: string[] }
export const memberRefused = () => fail('this operation needs an administrator', 403);
// A mailbox the member was not given looks like one that does not exist.
export const granted = (member: MemberAccess | undefined, mailboxId: unknown): boolean => !member || member.mailboxIds.includes(String(mailboxId));
export const scopedKey = (member: MemberAccess | undefined, key: string | null): string | null => (member && key ? `user:${member.userId}:${key}` : key);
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

const plainIp = (value: string) => value.replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/i, '');
const family = (value: string) => (isIP(value) === 6 ? 'ipv6' as const : 'ipv4' as const);

function addressList(entries: readonly string[]): BlockList {
  const list = new BlockList();
  for (const entry of entries) {
    const [address = '', prefix, extra] = entry.split('/');
    const bits = Number(prefix);
    if (!isIP(address) || extra !== undefined || (prefix !== undefined && !(/^\d{1,3}$/.test(prefix) && bits <= (isIP(address) === 6 ? 128 : 32)))) {
      throw fail('allowedIps must hold IP addresses or CIDR ranges', 400);
    }
    if (prefix === undefined) list.addAddress(address, family(address));
    else list.addSubnet(address, bits, family(address));
  }
  return list;
}

// What a key is narrowed to. Absent means no restriction; an empty list is refused rather than read as either.
export function normalizeRestrictions({ allowedSenders, allowedIps }: KeyRestrictions = {}): KeyRestrictions {
  const list = (value: unknown, field: string): string[] => {
    if (!Array.isArray(value) || !value.length || value.length > 100 || value.some((item) => typeof item !== 'string' || !item || item.length > 320)) {
      throw fail(`${field} must be a list of 1 to 100 entries`, 400);
    }
    return [...new Set(value as string[])];
  };
  const result: KeyRestrictions = {};
  if (allowedSenders !== undefined && allowedSenders !== null) {
    result.allowedSenders = list(allowedSenders, 'allowedSenders').map((entry) => entry.toLowerCase());
    if (result.allowedSenders.some((entry) => !/^[^\s<>@]*@[^\s<>@]+$/.test(entry))) throw fail('allowedSenders must hold addresses or @domain', 400);
  }
  if (allowedIps !== undefined && allowedIps !== null) {
    result.allowedIps = list(allowedIps, 'allowedIps');
    addressList(result.allowedIps);
  }
  return result;
}

export function requireAllowedSender({ allowedSenders }: KeyRestrictions, from: string): void {
  const address = from.toLowerCase();
  const domain = address.slice(address.lastIndexOf('@'));
  if (allowedSenders && !allowedSenders.some((entry) => entry === address || entry === domain)) throw fail('API key may not send from this address', 403);
}

export function ipAllowed({ allowedIps }: KeyRestrictions, ip: string): boolean {
  if (!allowedIps) return true;
  const address = plainIp(ip);
  return Boolean(isIP(address)) && addressList(allowedIps).check(address, family(address));
}

// Counts failed sign-ins per source address over one minute.
// shortcut: kept in memory, so each process counts alone; share it through the database if several serve one project.
export function failureLimiter(max: number) {
  if (!Number.isInteger(max) || max < 0 || max > 100_000) throw fail('maxAuthFailuresPerMinute is invalid', 400);
  const seen = new Map<string, { since: number; count: number }>();
  const current = (ip: string) => {
    const entry = seen.get(ip);
    return entry && Date.now() - entry.since < 60_000 ? entry : undefined;
  };
  return {
    blocked: (ip: string) => max > 0 && (current(ip)?.count ?? 0) >= max,
    clear: (ip: string) => { seen.delete(ip); },
    record(ip: string) {
      const entry = current(ip);
      if (entry) entry.count += 1;
      else {
        // Bounded: a flood of new addresses drops the oldest instead of growing without limit.
        if (seen.size >= 10_000) seen.delete(seen.keys().next().value!);
        seen.set(ip, { since: Date.now(), count: 1 });
      }
    },
  };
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
