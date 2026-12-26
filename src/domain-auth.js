import { isIP } from 'node:net';
import { resolveMx, resolveTxt, resolve4, resolve6 } from 'node:dns/promises';
import { getDomain } from 'tldts';

const defaultResolver = { resolveMx, resolveTxt, resolve4, resolve6 };
const domainOf = (address) => {
  if (typeof address !== 'string') return '';
  const at = address.lastIndexOf('@');
  return at > 0 ? address.slice(at + 1).replace(/>$/, '').toLowerCase() : '';
};
const txtStrings = (records) => records.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts));

function ipv4Number(value) {
  return value.split('.').reduce((result, part) => (result << 8n) | BigInt(Number(part)), 0n);
}

function ipv6Number(input) {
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

function inCidr(candidate, network, prefix) {
  const version = isIP(candidate);
  if (!version || version !== isIP(network)) return false;
  const bits = version === 4 ? 32 : 128;
  const length = prefix === undefined ? bits : Number(prefix);
  if (!Number.isInteger(length) || length < 0 || length > bits) return false;
  const convert = version === 4 ? ipv4Number : ipv6Number;
  const mask = length === 0 ? 0n : ((1n << BigInt(length)) - 1n) << BigInt(bits - length);
  return (convert(candidate) & mask) === (convert(network) & mask);
}

async function getTxt(resolver, name) {
  try { return txtStrings(await resolver.resolveTxt(name)); }
  catch (error) { if (['ENODATA', 'ENOTFOUND'].includes(error.code)) return []; throw error; }
}

export async function evaluateSpf({ ip, mailFrom, helo = '', resolver = defaultResolver }) {
  const senderDomain = domainOf(mailFrom) || helo.toLowerCase();
  if (!isIP(ip) || !senderDomain) return { result: 'permerror', domain: senderDomain, reason: 'invalid_identity' };
  const clientIp4 = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i)?.[1];
  let lookups = 0;
  const txt = (name) => { if (++lookups > 10) throw Object.assign(new Error('SPF DNS lookup limit exceeded'), { code: 'SPF_LOOKUP_LIMIT' }); return getTxt(resolver, name); };
  const lookup4 = async (name) => { if (++lookups > 10) throw Object.assign(new Error('SPF DNS lookup limit exceeded'), { code: 'SPF_LOOKUP_LIMIT' }); try { return await resolver.resolve4(name); } catch (error) { if (['ENODATA', 'ENOTFOUND'].includes(error.code)) return []; throw error; } };
  const lookup6 = async (name) => { if (++lookups > 10) throw Object.assign(new Error('SPF DNS lookup limit exceeded'), { code: 'SPF_LOOKUP_LIMIT' }); try { return await resolver.resolve6(name); } catch (error) { if (['ENODATA', 'ENOTFOUND'].includes(error.code)) return []; throw error; } };

  const evaluate = async (domain, depth = 0) => {
    if (depth > 10) return 'permerror';
    let records;
    try { records = (await txt(domain)).filter((record) => /^v=spf1(?:\s|$)/i.test(record)); }
    catch (error) { return error.code === 'SPF_LOOKUP_LIMIT' ? 'permerror' : 'temperror'; }
    if (records.length === 0) return 'none';
    if (records.length > 1) return 'permerror';
    const terms = records[0].trim().split(/\s+/).slice(1);
    let redirect;
    for (const term of terms) {
      if (term.includes('=')) {
        const [modifier, target] = term.split('=', 2);
        if (modifier.toLowerCase() === 'redirect') {
          if (redirect) return 'permerror';
          redirect = target;
        }
        continue;
      }
      const match = term.match(/^([+?~-]?)([a-z0-9]+)(?::([^/]+))?(?:\/([0-9]+))?(?:\/([0-9]+))?$/i);
      if (!match) return 'permerror';
      const [, qualifier = '+', rawMechanism, argument, cidr4, cidr6] = match;
      const mechanism = rawMechanism.toLowerCase();
      const result = qualifier === '-' ? 'fail' : qualifier === '~' ? 'softfail' : qualifier === '?' ? 'neutral' : 'pass';
      if (mechanism === 'all') return result;
      if (mechanism === 'ip4' || mechanism === 'ip6') {
        const version = mechanism === 'ip4' ? 4 : 6;
        const network = argument ?? '';
        const candidate = version === 4 ? (clientIp4 ?? ip) : ip;
        const prefix = version === 4 ? cidr4 : cidr6;
        if (isIP(network) === version && inCidr(candidate, network, prefix)) return result;
        continue;
      }
      if (mechanism === 'a') {
        const target = argument ?? domain;
        const recordsForAddress = isIP(ip) === 4 ? await lookup4(target) : await lookup6(target);
        const network = argument?.split('/') ?? [];
        if (recordsForAddress.some((record) => inCidr(ip, record, network[1] ?? (isIP(ip) === 4 ? cidr4 : cidr6)))) return result;
        continue;
      }
      if (mechanism === 'mx') {
        let mxRecords;
        try { if (++lookups > 10) return 'permerror'; mxRecords = await resolver.resolveMx(argument ?? domain); }
        catch (error) { if (['ENODATA', 'ENOTFOUND'].includes(error.code)) mxRecords = []; else return 'temperror'; }
        let matched = false;
        for (const mx of mxRecords.slice(0, 10)) {
          const addresses = isIP(ip) === 4 ? await lookup4(mx.exchange) : await lookup6(mx.exchange);
          if (addresses.some((record) => inCidr(ip, record, isIP(ip) === 4 ? cidr4 : cidr6))) matched = true;
        }
        if (matched) return result;
        continue;
      }
      if (mechanism === 'include') {
        const included = await evaluate(argument ?? '', depth + 1);
        if (included === 'pass') return result;
        if (['temperror', 'permerror'].includes(included)) return included;
        continue;
      }
      return 'permerror';
    }
    return redirect ? evaluate(redirect, depth + 1) : 'neutral';
  };

  try {
    const result = await evaluate(senderDomain);
    return { result, domain: senderDomain, dnsLookups: lookups };
  } catch {
    return { result: 'temperror', domain: senderDomain, dnsLookups: lookups };
  }
}

export async function evaluateDmarc({ fromDomain, envelopeDomain, spfResult, dkimResults = [], resolver = defaultResolver, organizationalDomain }) {
  const domain = fromDomain.toLowerCase();
  const getOrganizationalDomain = organizationalDomain ?? ((name) => getDomain(name, { allowPrivateDomains: true }) ?? name);
  let recordDomain = domain;
  let records = [];
  try { records = (await getTxt(resolver, `_dmarc.${recordDomain}`)).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record)); }
  catch (error) { return { result: 'temperror', reason: error.code ?? 'DNS_LOOKUP_FAILED', policy: 'none', aligned: false }; }
  if (!records.length && domain.split('.').length > 2) {
    recordDomain = getOrganizationalDomain(domain);
    try { records = (await getTxt(resolver, `_dmarc.${recordDomain}`)).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record)); }
    catch (error) { return { result: 'temperror', reason: error.code ?? 'DNS_LOOKUP_FAILED', policy: 'none', aligned: false }; }
  }
  if (records.length > 1) return { result: 'permerror', reason: 'multiple_dmarc_records', policy: 'none', aligned: false };
  if (!records.length) return { result: 'none', policy: 'none', aligned: false };
  const tags = Object.fromEntries(records[0].split(';').map((part) => part.trim()).filter(Boolean).map((part) => {
    const at = part.indexOf('=');
    return at < 0 ? [part.toLowerCase(), ''] : [part.slice(0, at).trim().toLowerCase(), part.slice(at + 1).trim().toLowerCase()];
  }));
  if (tags.v !== 'dmarc1' || !['none', 'quarantine', 'reject'].includes(tags.p)) return { result: 'permerror', reason: 'invalid_dmarc_policy', policy: 'none', aligned: false };
  const aligned = (authDomain, strict) => {
    if (!authDomain) return false;
    if (strict) return authDomain.toLowerCase() === domain;
    const organization = getOrganizationalDomain;
    return organization(authDomain.toLowerCase()) === organization(domain);
  };
  const spfAligned = spfResult?.result === 'pass' && aligned(envelopeDomain, tags.aspf === 's');
  const dkimAligned = dkimResults.some((result) => result.status === 'pass' && aligned(result.domain, tags.adkim === 's'));
  const pass = spfAligned || dkimAligned;
  const policy = recordDomain !== domain && tags.sp ? tags.sp : tags.p;
  return { result: pass ? 'pass' : 'fail', policy, aligned: pass, spfAligned, dkimAligned, recordDomain };
}
