import { isIP } from 'node:net';
import { resolveMx, resolveTxt, resolve4, resolve6 } from 'node:dns/promises';
import { getDomain } from 'tldts';

const defaultResolver = { resolveMx, resolveTxt, resolve4, resolve6 };
type Resolver = typeof defaultResolver | any;
interface SpfContext { ip: string; clientIp4?: string; resolver: Resolver; lookups: number }
interface Term { qualifier: string; name: string; argument?: string; cidr4?: string; cidr6?: string }
type Outcome = boolean | string;
export interface SpfResult { result: string; domain: string; reason?: string; dnsLookups?: number }
export interface DmarcResult { result: string; policy: string; reason?: string; aligned?: boolean; spfAligned?: boolean; dkimAligned?: boolean; recordDomain?: string }
export interface SpfInput { ip: string; mailFrom: string; helo?: string; resolver?: Resolver }
export interface DmarcInput {
  fromDomain: string; envelopeDomain: string; spfResult?: { result: string }; dkimResults?: Array<{ status: string; domain?: string }>;
  resolver?: Resolver; organizationalDomain?: (domain: string) => string;
}

const errorCode = (error: unknown): string => (error as NodeJS.ErrnoException).code ?? '';
const domainOf = (address: unknown): string => {
  if (typeof address !== 'string') return '';
  const at = address.lastIndexOf('@');
  return at > 0 ? address.slice(at + 1).replace(/>$/, '').toLowerCase() : '';
};
const txtStrings = (records: any[]): string[] => records.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));

function ipv4Number(value: string): bigint {
  return value.split('.').reduce((result, part) => (result << 8n) | BigInt(Number(part)), 0n);
}

function ipv6Number(input: string): bigint {
  let value = input.toLowerCase();
  if (value.includes('.')) {
    const lastColon = value.lastIndexOf(':');
    const v4 = ipv4Number(value.slice(lastColon + 1));
    value = `${value.slice(0, lastColon)}:${((v4 >> 16n) & 0xffffn).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = value.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const groups = halves.length === 1 ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right];
  return groups.reduce((result, group) => (result << 16n) | BigInt(`0x${group || '0'}`), 0n);
}

function inCidr(candidate: string, network: string, prefix?: string): boolean {
  const version = isIP(candidate);
  if (!version || version !== isIP(network)) return false;
  const bits = version === 4 ? 32 : 128;
  const length = prefix === undefined ? bits : Number(prefix);
  if (!Number.isInteger(length) || length < 0 || length > bits) return false;
  const convert = version === 4 ? ipv4Number : ipv6Number;
  const mask = length === 0 ? 0n : ((1n << BigInt(length)) - 1n) << BigInt(bits - length);
  return (convert(candidate) & mask) === (convert(network) & mask);
}

async function getTxt(resolver: Resolver, name: string): Promise<string[]> {
  try { return txtStrings(await resolver.resolveTxt(name)); }
  catch (error) { if (['ENODATA', 'ENOTFOUND'].includes(errorCode(error))) return []; throw error; }
}

const NO_DATA = ['ENODATA', 'ENOTFOUND'];
const SPF_RESULTS: Record<string, string> = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };
const lookupLimit = () => Object.assign(new Error('SPF DNS lookup limit exceeded'), { code: 'SPF_LOOKUP_LIMIT' });

// RFC 7208 4.6.4: one budget of ten DNS-querying terms for the whole evaluation.
async function spfQuery<T>(context: SpfContext, query: () => Promise<T[]>): Promise<T[]> {
  if (++context.lookups > 10) throw lookupLimit();
  try { return await query(); } catch (error) { if (NO_DATA.includes(errorCode(error))) return []; throw error; }
}

const addressesOf = (context: SpfContext, name: string) => spfQuery<string>(context, () => (isIP(context.ip) === 4 ? context.resolver.resolve4(name) : context.resolver.resolve6(name)));

async function matchesAnyAddress(context: SpfContext, names: string[], { cidr4, cidr6 }: Term): Promise<boolean> {
  const prefix = isIP(context.ip) === 4 ? cidr4 : cidr6;
  let matched = false;
  for (const name of names) {
    if ((await addressesOf(context, name)).some((record) => inCidr(context.ip, record, prefix))) matched = true;
  }
  return matched;
}

// ip4 and ip6 carry a single prefix length, which the term pattern captures first.
const matchesNetwork = (version: number, candidate: string, { argument = '', cidr4, cidr6 }: Term) =>
  cidr6 === undefined && isIP(argument) === version && inCidr(candidate, argument, cidr4);

// Each mechanism answers true/false, or a final result string that ends the evaluation.
type Mechanism = (context: SpfContext, term: Term, domain: string, depth: number) => Promise<Outcome>;
const mechanisms: Record<string, Mechanism> = {
  all: async () => true,
  ip4: async (context, term) => matchesNetwork(4, context.clientIp4 ?? context.ip, term),
  ip6: async (context, term) => matchesNetwork(6, context.ip, term),
  a: (context, term, domain) => matchesAnyAddress(context, [term.argument ?? domain], term),
  mx: async (context, term, domain) => {
    const exchanges = await spfQuery<{ exchange: string }>(context, () => context.resolver.resolveMx(term.argument ?? domain));
    return matchesAnyAddress(context, exchanges.slice(0, 10).map((mx) => mx.exchange), term);
  },
  include: async (context, { argument = '' }, domain, depth) => {
    const included = await evaluateDomain(context, argument, depth + 1);
    return ['temperror', 'permerror'].includes(included) ? included : included === 'pass';
  },
};

function parseSpfTerms(record: string): { terms: Array<Term | null>; redirect?: string } | null {
  const terms: Array<Term | null> = [];
  let redirect: string | undefined;
  for (const term of record.trim().split(/\s+/).slice(1)) {
    if (term.includes('=')) {
      const [modifier, target] = term.split('=', 2);
      if (modifier!.toLowerCase() !== 'redirect') continue;
      if (redirect) return null;
      redirect = target;
      continue;
    }
    const match = term.match(/^([+?~-]?)([a-z0-9]+)(?::([^/]+))?(?:\/([0-9]+))?(?:\/\/([0-9]+))?$/i);
    terms.push(match && { qualifier: match[1] || '+', name: match[2]!.toLowerCase(), argument: match[3], cidr4: match[4], cidr6: match[5] });
  }
  return { terms, redirect };
}

async function evaluateDomain(context: SpfContext, domain: string, depth = 0): Promise<string> {
  if (depth > 10) return 'permerror';
  const records = (await spfQuery(context, async () => txtStrings(await context.resolver.resolveTxt(domain)))).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
  if (records.length !== 1) return records.length ? 'permerror' : 'none';
  const parsed = parseSpfTerms(records[0]!);
  if (!parsed) return 'permerror';
  for (const term of parsed.terms) {
    // Terms are evaluated in order, so a syntax error only counts once it is reached.
    if (!term || !Object.hasOwn(mechanisms, term.name)) return 'permerror';
    const outcome = await mechanisms[term.name]!(context, term, domain, depth);
    if (outcome === true) return SPF_RESULTS[term.qualifier]!;
    if (outcome) return outcome;
  }
  return parsed.redirect ? evaluateDomain(context, parsed.redirect, depth + 1) : 'neutral';
}

export async function evaluateSpf({ ip, mailFrom, helo = '', resolver = defaultResolver }: SpfInput): Promise<SpfResult> {
  const senderDomain = domainOf(mailFrom) || helo.toLowerCase();
  if (!isIP(ip) || !senderDomain) return { result: 'permerror', domain: senderDomain, reason: 'invalid_identity' };
  const context: SpfContext = { ip, clientIp4: ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i)?.[1], resolver, lookups: 0 };
  let result: string;
  try { result = await evaluateDomain(context, senderDomain); }
  catch (error) { result = errorCode(error) === 'SPF_LOOKUP_LIMIT' ? 'permerror' : 'temperror'; }
  return { result, domain: senderDomain, dnsLookups: context.lookups };
}

export async function evaluateDmarc({ fromDomain, envelopeDomain, spfResult, dkimResults = [], resolver = defaultResolver, organizationalDomain }: DmarcInput): Promise<DmarcResult> {
  const domain = fromDomain.toLowerCase();
  const getOrganizationalDomain = organizationalDomain ?? ((name: string) => getDomain(name, { allowPrivateDomains: true }) ?? name);
  let recordDomain = domain;
  let records: string[] = [];
  try { records = (await getTxt(resolver, `_dmarc.${recordDomain}`)).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record)); }
  catch (error) { return { result: 'temperror', reason: errorCode(error) || 'DNS_LOOKUP_FAILED', policy: 'none', aligned: false }; }
  if (!records.length && domain.split('.').length > 2) {
    recordDomain = getOrganizationalDomain(domain);
    try { records = (await getTxt(resolver, `_dmarc.${recordDomain}`)).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record)); }
    catch (error) { return { result: 'temperror', reason: errorCode(error) || 'DNS_LOOKUP_FAILED', policy: 'none', aligned: false }; }
  }
  if (records.length > 1) return { result: 'permerror', reason: 'multiple_dmarc_records', policy: 'none', aligned: false };
  if (!records.length) return { result: 'none', policy: 'none', aligned: false };
  const tags = Object.fromEntries(records[0]!.split(';').map((part) => part.trim()).filter(Boolean).map((part) => {
    const at = part.indexOf('=');
    return at < 0 ? [part.toLowerCase(), ''] : [part.slice(0, at).trim().toLowerCase(), part.slice(at + 1).trim().toLowerCase()];
  }));
  if (tags.v !== 'dmarc1' || !['none', 'quarantine', 'reject'].includes(tags.p!)) return { result: 'permerror', reason: 'invalid_dmarc_policy', policy: 'none', aligned: false };
  const aligned = (authDomain: string | undefined, strict: boolean) => {
    if (!authDomain) return false;
    if (strict) return authDomain.toLowerCase() === domain;
    const organization = getOrganizationalDomain;
    return organization(authDomain.toLowerCase()) === organization(domain);
  };
  const spfAligned = spfResult?.result === 'pass' && aligned(envelopeDomain, tags.aspf === 's');
  const dkimAligned = dkimResults.some((result) => result.status === 'pass' && aligned(result.domain, tags.adkim === 's'));
  const pass = spfAligned || dkimAligned;
  const policy = recordDomain !== domain && tags.sp ? tags.sp : tags.p!;
  return { result: pass ? 'pass' : 'fail', policy, aligned: pass, spfAligned, dkimAligned, recordDomain };
}
