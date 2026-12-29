// MTA-STS (RFC 8461) for direct MX delivery: policy discovery, parsing, MX matching and cache rules.
import { lookup, resolveTxt } from 'node:dns/promises';
import { get } from 'node:https';
import { blockedAddress } from './smtp-transport.js';
import type { Awaitable, MtaStsOptions } from '../types/common.js';

export interface StsPolicy { id: string; mode: 'enforce' | 'testing' | 'none'; mx: string[]; maxAge: number; fetchedAt: number }
export interface PolicyCache { load(domain: string): Awaitable<StsPolicy | null>; save(domain: string, policy: StsPolicy): Awaitable<unknown> }
interface FetchSettings { timeoutMs?: number; allowPrivate?: boolean; port?: number; ca?: string | Buffer }

const MAX_POLICY_BYTES = 64 * 1024;
const MAX_AGE = 31_557_600;
const REFRESH_MS = 24 * 60 * 60 * 1000;
const RETRY_FETCH_MS = 5 * 60 * 1000;
// shortcut: failed fetches are remembered per process; several workers may each retry within the five minutes.
const failures = new Map<string, number>();

export function recordId(records: string[][]): string | null {
  const found = records.map((parts) => parts.join('')).filter((record) => record.startsWith('v=STSv1;'));
  if (found.length !== 1) return null;
  const ids = found[0]!.split(';').map((field) => /^\s*id=([A-Za-z0-9]{1,32})\s*$/.exec(field)?.[1]).filter(Boolean);
  return ids.length === 1 ? ids[0]! : null;
}

export function parsePolicy(text: string): Pick<StsPolicy, 'mode' | 'mx' | 'maxAge'> | null {
  const fields = new Map<string, string>();
  const mx: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    const pair = /^([a-zA-Z0-9_.-]+):[ \t]*(.*?)[ \t]*$/.exec(line);
    if (!pair) { if (line.trim()) return null; continue; }
    const [, key, value] = pair as unknown as [string, string, string];
    if (key === 'mx') mx.push(value.toLowerCase().replace(/\.$/, ''));
    else if (!fields.has(key)) fields.set(key, value);
  }
  const mode = fields.get('mode') as StsPolicy['mode'];
  const age = fields.get('max_age') ?? '';
  if (fields.get('version') !== 'STSv1' || !['enforce', 'testing', 'none'].includes(mode)) return null;
  if (!/^\d{1,10}$/.test(age) || Number(age) > MAX_AGE) return null;
  if (mx.some((pattern) => !/^(\*\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(pattern)) || (mode !== 'none' && !mx.length)) return null;
  return { mode, mx, maxAge: Number(age) };
}

// "*." stands for exactly one label.
export function mxAllowed(patterns: string[], exchange: string): boolean {
  const host = exchange.toLowerCase().replace(/\.$/, '');
  const dot = host.indexOf('.');
  return patterns.some((pattern) => (pattern.startsWith('*.') ? dot > 0 && host.slice(dot + 1) === pattern.slice(2) : host === pattern));
}

// No redirects, a verified certificate for mta-sts.<domain>, and only public addresses: the domain is chosen by the recipient.
export async function fetchPolicy(domain: string, { timeoutMs = 10_000, allowPrivate = false, port = 443, ca }: FetchSettings = {}): Promise<string> {
  const name = `mta-sts.${domain}`;
  const addresses = await lookup(name, { all: true, verbatim: true });
  if (!addresses.length || (!allowPrivate && addresses.some(({ address }) => blockedAddress(address)))) throw new Error('MTA-STS policy host has no public address');
  const address = (addresses.find(({ family }) => family === 4) ?? addresses[0]!).address;
  return new Promise<string>((resolve, reject) => {
    const request = get({ host: address, port, servername: name, path: '/.well-known/mta-sts.txt', headers: { host: name }, agent: false, ca, rejectUnauthorized: true, signal: AbortSignal.timeout(timeoutMs) }, (response) => {
      const fail = (reason: string) => { reject(new Error(reason)); request.destroy(); };
      if (response.statusCode !== 200 || !/^text\/plain\b/i.test(response.headers['content-type'] ?? '')) return fail('MTA-STS policy response is not usable');
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('data', (chunk: Buffer) => { size += chunk.length; if (size > MAX_POLICY_BYTES) return fail('MTA-STS policy is too large'); chunks.push(chunk); });
      response.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      response.on('error', reject);
    });
    request.on('error', reject);
  });
}

async function refreshed(domain: string, id: string, read: (domain: string) => Promise<string>): Promise<StsPolicy | null> {
  const key = `${domain} ${id}`;
  if (Date.now() - (failures.get(key) ?? 0) < RETRY_FETCH_MS) return null;
  try {
    const parsed = parsePolicy(await read(domain));
    if (parsed) { failures.delete(key); return { id, ...parsed, fetchedAt: Date.now() }; }
  } catch { /* an unreachable policy never removes a cached one */ }
  failures.set(key, Date.now());
  return null;
}

// The MX patterns delivery is restricted to, or null when no policy is being enforced.
export async function enforcedMx(domain: string, cache: PolicyCache, options: MtaStsOptions & FetchSettings = {}): Promise<string[] | null> {
  const cached = await cache.load(domain);
  let policy = cached && cached.fetchedAt + cached.maxAge * 1000 > Date.now() ? cached : null;
  let id: string | null = null;
  try { id = recordId(await (options.resolveTxt ?? resolveTxt)(`_mta-sts.${domain}`)); }
  catch { /* without an answer the cached policy stands */ }
  if (id && (!policy || policy.id !== id || Date.now() - policy.fetchedAt > REFRESH_MS)) {
    const next = await refreshed(domain, id, options.fetchPolicy ?? ((name) => fetchPolicy(name, options)));
    if (next) { policy = next; await cache.save(domain, next); }
  }
  return policy?.mode === 'enforce' ? policy.mx : null;
}
