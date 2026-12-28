import { resolveMx, resolveTxt } from 'node:dns/promises';
import { domainToASCII } from 'node:url';

type Lookup<T> = { status: 'present' | 'missing'; records: T[] } | { status: 'error'; code: string; records: T[] };
interface Resolver { resolveMx?: typeof resolveMx; resolveTxt?: (name: string) => Promise<string[][]> }

function normalizeDomain(value: unknown): string {
  if (typeof value !== 'string' || !value.trim() || value.length > 253) {
    throw new TypeError('domain must be a valid DNS name');
  }
  const domain = domainToASCII(value.trim().replace(/\.$/, '')).toLowerCase();
  const labels = domain.split('.');
  if (!domain || labels.length < 2 || labels.some((label) => !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) {
    throw new TypeError('domain must be a valid DNS name');
  }
  return domain;
}

async function inspectRecord<T>(query: () => Promise<T[]>): Promise<Lookup<T>> {
  try {
    const records = await query();
    return { status: records.length ? 'present' : 'missing', records };
  } catch (caught) {
    const error = caught as { code?: unknown };
    if (error.code === 'ENODATA' || error.code === 'ENOTFOUND') return { status: 'missing', records: [] };
    return { status: 'error', code: typeof error.code === 'string' ? error.code : 'DNS_LOOKUP_FAILED', records: [] };
  }
}

function normalizeSelectors(selectors: unknown): string[] {
  if (!Array.isArray(selectors) || selectors.length > 20) throw new TypeError('dkimSelectors must contain at most 20 DNS labels');
  return [...new Set(selectors.map((selector) => {
    if (typeof selector !== 'string' || selector.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(selector)) {
      throw new TypeError('DKIM selector must be a valid DNS label');
    }
    return selector.toLowerCase();
  }))];
}

export async function diagnoseDomain(value: unknown, resolver: Resolver = {}, { dkimSelectors = [] }: { dkimSelectors?: string[] } = {}) {
  const domain = normalizeDomain(value);
  const selectors = normalizeSelectors(dkimSelectors);
  const mxLookup = resolver.resolveMx ?? resolveMx;
  const txtLookup = resolver.resolveTxt ?? resolveTxt;
  const [mx, txt, dmarcTxt, ...dkimTxt] = await Promise.all([
    inspectRecord(() => mxLookup(domain)),
    inspectRecord(() => txtLookup(domain)),
    inspectRecord(() => txtLookup(`_dmarc.${domain}`)),
    ...selectors.map((selector) => inspectRecord(() => txtLookup(`${selector}._domainkey.${domain}`))),
  ]);

  const spfRecords = txt.records.map((parts) => parts.join('')).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
  const dmarcRecords = dmarcTxt.records.map((parts) => parts.join('')).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record));
  const summarizeTxt = (records: string[]) => records.length === 1
    ? { status: 'present', record: records[0] }
    : records.length > 1
      ? { status: 'multiple', records }
      : { status: records.length === 0 ? 'missing' : 'error' };

  return {
    domain,
    checkedAt: new Date().toISOString(),
    mx: mx.status === 'present'
      ? { status: 'present', records: mx.records.map(({ exchange, priority }) => ({ exchange, priority })).sort((a, b) => a.priority - b.priority || a.exchange.localeCompare(b.exchange)) }
      : mx,
    spf: txt.status === 'error' ? txt : summarizeTxt(spfRecords),
    dmarc: dmarcTxt.status === 'error' ? dmarcTxt : summarizeTxt(dmarcRecords),
    dkim: Object.fromEntries(selectors.map((selector, index) => {
      const lookup = dkimTxt[index]!;
      const records = lookup.records.map((parts) => parts.join('')).filter((record) => /^v=dkim1(?:\s|;|$)/i.test(record));
      return [selector, lookup.status === 'error' ? lookup : summarizeTxt(records)];
    })),
    note: 'DNS presence checks only; this does not validate policy correctness or DKIM signatures, SMTP reachability, or message delivery.',
  };
}
