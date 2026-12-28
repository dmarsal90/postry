import { isIP } from 'node:net';
import { resolveMx, resolveTxt, resolve4, resolve6 } from 'node:dns/promises';
import { getDomain } from 'tldts';
const defaultResolver = { resolveMx, resolveTxt, resolve4, resolve6 };
const errorCode = (error) => error.code ?? '';
const domainOf = (address) => {
    if (typeof address !== 'string')
        return '';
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
    if (!version || version !== isIP(network))
        return false;
    const bits = version === 4 ? 32 : 128;
    const length = prefix === undefined ? bits : Number(prefix);
    if (!Number.isInteger(length) || length < 0 || length > bits)
        return false;
    const convert = version === 4 ? ipv4Number : ipv6Number;
    const mask = length === 0 ? 0n : ((1n << BigInt(length)) - 1n) << BigInt(bits - length);
    return (convert(candidate) & mask) === (convert(network) & mask);
}
async function getTxt(resolver, name) {
    try {
        return txtStrings(await resolver.resolveTxt(name));
    }
    catch (error) {
        if (['ENODATA', 'ENOTFOUND'].includes(errorCode(error)))
            return [];
        throw error;
    }
}
const NO_DATA = ['ENODATA', 'ENOTFOUND'];
const SPF_RESULTS = { '+': 'pass', '-': 'fail', '~': 'softfail', '?': 'neutral' };
const lookupLimit = () => Object.assign(new Error('SPF DNS lookup limit exceeded'), { code: 'SPF_LOOKUP_LIMIT' });
// RFC 7208 4.6.4: one budget of ten DNS-querying terms for the whole evaluation.
async function spfQuery(context, query) {
    if (++context.lookups > 10)
        throw lookupLimit();
    try {
        return await query();
    }
    catch (error) {
        if (NO_DATA.includes(errorCode(error)))
            return [];
        throw error;
    }
}
const addressesOf = (context, name) => spfQuery(context, () => (isIP(context.ip) === 4 ? context.resolver.resolve4(name) : context.resolver.resolve6(name)));
async function matchesAnyAddress(context, names, { cidr4, cidr6 }) {
    const prefix = isIP(context.ip) === 4 ? cidr4 : cidr6;
    let matched = false;
    for (const name of names) {
        if ((await addressesOf(context, name)).some((record) => inCidr(context.ip, record, prefix)))
            matched = true;
    }
    return matched;
}
// ip4 and ip6 carry a single prefix length, which the term pattern captures first.
const matchesNetwork = (version, candidate, { argument = '', cidr4, cidr6 }) => cidr6 === undefined && isIP(argument) === version && inCidr(candidate, argument, cidr4);
const mechanisms = {
    all: async () => true,
    ip4: async (context, term) => matchesNetwork(4, context.clientIp4 ?? context.ip, term),
    ip6: async (context, term) => matchesNetwork(6, context.ip, term),
    a: (context, term, domain) => matchesAnyAddress(context, [term.argument ?? domain], term),
    mx: async (context, term, domain) => {
        const exchanges = await spfQuery(context, () => context.resolver.resolveMx(term.argument ?? domain));
        return matchesAnyAddress(context, exchanges.slice(0, 10).map((mx) => mx.exchange), term);
    },
    include: async (context, { argument = '' }, domain, depth) => {
        const included = await evaluateDomain(context, argument, depth + 1);
        return ['temperror', 'permerror'].includes(included) ? included : included === 'pass';
    },
};
function parseSpfTerms(record) {
    const terms = [];
    let redirect;
    for (const term of record.trim().split(/\s+/).slice(1)) {
        if (term.includes('=')) {
            const [modifier, target] = term.split('=', 2);
            if (modifier.toLowerCase() !== 'redirect')
                continue;
            if (redirect)
                return null;
            redirect = target;
            continue;
        }
        const match = term.match(/^([+?~-]?)([a-z0-9]+)(?::([^/]+))?(?:\/([0-9]+))?(?:\/\/([0-9]+))?$/i);
        terms.push(match && { qualifier: match[1] || '+', name: match[2].toLowerCase(), argument: match[3], cidr4: match[4], cidr6: match[5] });
    }
    return { terms, redirect };
}
async function evaluateDomain(context, domain, depth = 0) {
    if (depth > 10)
        return 'permerror';
    const records = (await spfQuery(context, async () => txtStrings(await context.resolver.resolveTxt(domain)))).filter((record) => /^v=spf1(?:\s|$)/i.test(record));
    if (records.length !== 1)
        return records.length ? 'permerror' : 'none';
    const parsed = parseSpfTerms(records[0]);
    if (!parsed)
        return 'permerror';
    for (const term of parsed.terms) {
        // Terms are evaluated in order, so a syntax error only counts once it is reached.
        if (!term || !Object.hasOwn(mechanisms, term.name))
            return 'permerror';
        const outcome = await mechanisms[term.name](context, term, domain, depth);
        if (outcome === true)
            return SPF_RESULTS[term.qualifier];
        if (outcome)
            return outcome;
    }
    return parsed.redirect ? evaluateDomain(context, parsed.redirect, depth + 1) : 'neutral';
}
export async function evaluateSpf({ ip, mailFrom, helo = '', resolver = defaultResolver }) {
    const senderDomain = domainOf(mailFrom) || helo.toLowerCase();
    if (!isIP(ip) || !senderDomain)
        return { result: 'permerror', domain: senderDomain, reason: 'invalid_identity' };
    const context = { ip, clientIp4: ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i)?.[1], resolver, lookups: 0 };
    let result;
    try {
        result = await evaluateDomain(context, senderDomain);
    }
    catch (error) {
        result = errorCode(error) === 'SPF_LOOKUP_LIMIT' ? 'permerror' : 'temperror';
    }
    return { result, domain: senderDomain, dnsLookups: context.lookups };
}
export async function evaluateDmarc({ fromDomain, envelopeDomain, spfResult, dkimResults = [], resolver = defaultResolver, organizationalDomain }) {
    const domain = fromDomain.toLowerCase();
    const getOrganizationalDomain = organizationalDomain ?? ((name) => getDomain(name, { allowPrivateDomains: true }) ?? name);
    let recordDomain = domain;
    let records = [];
    try {
        records = (await getTxt(resolver, `_dmarc.${recordDomain}`)).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record));
    }
    catch (error) {
        return { result: 'temperror', reason: errorCode(error) || 'DNS_LOOKUP_FAILED', policy: 'none', aligned: false };
    }
    if (!records.length && domain.split('.').length > 2) {
        recordDomain = getOrganizationalDomain(domain);
        try {
            records = (await getTxt(resolver, `_dmarc.${recordDomain}`)).filter((record) => /^v=dmarc1(?:\s|;|$)/i.test(record));
        }
        catch (error) {
            return { result: 'temperror', reason: errorCode(error) || 'DNS_LOOKUP_FAILED', policy: 'none', aligned: false };
        }
    }
    if (records.length > 1)
        return { result: 'permerror', reason: 'multiple_dmarc_records', policy: 'none', aligned: false };
    if (!records.length)
        return { result: 'none', policy: 'none', aligned: false };
    const tags = Object.fromEntries(records[0].split(';').map((part) => part.trim()).filter(Boolean).map((part) => {
        const at = part.indexOf('=');
        return at < 0 ? [part.toLowerCase(), ''] : [part.slice(0, at).trim().toLowerCase(), part.slice(at + 1).trim().toLowerCase()];
    }));
    if (tags.v !== 'dmarc1' || !['none', 'quarantine', 'reject'].includes(tags.p))
        return { result: 'permerror', reason: 'invalid_dmarc_policy', policy: 'none', aligned: false };
    const aligned = (authDomain, strict) => {
        if (!authDomain)
            return false;
        if (strict)
            return authDomain.toLowerCase() === domain;
        const organization = getOrganizationalDomain;
        return organization(authDomain.toLowerCase()) === organization(domain);
    };
    const spfAligned = spfResult?.result === 'pass' && aligned(envelopeDomain, tags.aspf === 's');
    const dkimAligned = dkimResults.some((result) => result.status === 'pass' && aligned(result.domain, tags.adkim === 's'));
    const pass = spfAligned || dkimAligned;
    const policy = recordDomain !== domain && tags.sp ? tags.sp : tags.p;
    return { result: pass ? 'pass' : 'fail', policy, aligned: pass, spfAligned, dkimAligned, recordDomain };
}
