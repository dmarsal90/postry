import { createSign, createVerify, createHash, createPublicKey } from 'node:crypto';
import { resolveTxt as dnsResolveTxt } from 'node:dns/promises';

function splitMessage(raw) {
  const separator = raw.search(/\r?\n\r?\n/);
  if (separator < 0) throw new TypeError('MIME message has no header/body separator');
  const match = raw.slice(separator).match(/^\r?\n\r?\n/);
  const delimiter = match?.[0] ?? '\r\n\r\n';
  const headers = raw.slice(0, separator).replace(/\r?\n[ \t]+/g, ' ').split(/\r?\n/).map((line) => {
    const colon = line.indexOf(':');
    if (colon < 1) return null;
    return { name: line.slice(0, colon), value: line.slice(colon + 1).trim() };
  }).filter(Boolean);
  return { headers, body: raw.slice(separator + delimiter.length) };
}

function canonicalBody(body) {
  const lines = body.replace(/\r?\n/g, '\n').split('\n').map((line) => line.replace(/[ \t]+$/g, '').replace(/[ \t]+/g, ' '));
  while (lines.length && lines.at(-1) === '') lines.pop();
  return `${lines.join('\r\n')}\r\n`;
}

function canonicalHeader(header) {
  return `${header.name.toLowerCase()}:${header.value.replace(/[ \t]+/g, ' ').trim()}\r\n`;
}

function selectHeaders(headers, names) {
  const used = new Set();
  const selected = [];
  for (const name of names) {
    const index = headers.findLastIndex((header, candidate) => header.name.toLowerCase() === name && !used.has(candidate));
    if (index < 0) throw new TypeError(`DKIM signed header is missing: ${name}`);
    used.add(index);
    selected.push(headers[index]);
  }
  return selected;
}

function tagsOf(value) {
  return Object.fromEntries(value.split(';').map((part) => part.trim()).filter(Boolean).map((part) => {
    const index = part.indexOf('=');
    return index < 0 ? [part.toLowerCase(), ''] : [part.slice(0, index).trim().toLowerCase(), part.slice(index + 1).trim()];
  }));
}

export function createDkimSigner({ domain, selector, privateKey, headers = ['from', 'to', 'subject', 'date', 'message-id', 'mime-version', 'content-type', 'content-transfer-encoding'] }) {
  if (typeof domain !== 'string' || !/^[a-z0-9.-]+$/i.test(domain) || typeof selector !== 'string' || !/^[a-z0-9_-]+$/i.test(selector)) {
    throw new TypeError('DKIM domain or selector is invalid');
  }
  if (!privateKey) throw new TypeError('DKIM privateKey is required');
  const signedHeaders = headers.map((name) => name.toLowerCase());
  return {
    sign(raw) {
      const parsed = splitMessage(raw);
      const selected = selectHeaders(parsed.headers, signedHeaders);
      const bodyHash = createHash('sha256').update(canonicalBody(parsed.body)).digest('base64');
      const tagValue = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=${domain.toLowerCase()}; s=${selector}; h=${signedHeaders.join(':')}; bh=${bodyHash}; b=`;
      const signatureHeader = { name: 'DKIM-Signature', value: tagValue };
      const signer = createSign('RSA-SHA256');
      signer.update(selected.map(canonicalHeader).join('') + canonicalHeader(signatureHeader));
      const signature = signer.sign(privateKey, 'base64');
      return `DKIM-Signature: ${tagValue}${signature}\r\n${raw}`;
    },
  };
}

export async function verifyDkim(raw, { resolveTxt = dnsResolveTxt } = {}) {
  const { headers, body } = splitMessage(raw);
  const signature = headers.find((header) => header.name.toLowerCase() === 'dkim-signature');
  if (!signature) return { status: 'none' };
  const tags = tagsOf(signature.value);
  const fail = (reason) => ({ status: 'fail', reason, domain: tags.d, selector: tags.s });
  if (tags.v !== '1' || tags.a !== 'rsa-sha256' || tags.c !== 'relaxed/relaxed' || !tags.d || !tags.s || !tags.h || !tags.bh || !tags.b) return fail('unsupported_signature');
  if (createHash('sha256').update(canonicalBody(body)).digest('base64') !== tags.bh.replace(/[ \t]/g, '')) return fail('body_hash_mismatch');
  const recordName = `${tags.s}._domainkey.${tags.d}`;
  let txt;
  try { txt = await resolveTxt(recordName); } catch (error) { return { status: 'temperror', reason: error.code ?? 'DNS_LOOKUP_FAILED', domain: tags.d, selector: tags.s }; }
  const records = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts)).filter((value) => /^v=DKIM1(?:\s|;|$)/i.test(value));
  if (records.length !== 1) return fail(records.length ? 'multiple_key_records' : 'key_not_found');
  const keyTags = tagsOf(records[0]);
  if (!keyTags.p) return fail('key_revoked_or_missing');
  try {
    const key = createPublicKey({ key: Buffer.from(keyTags.p, 'base64'), format: 'der', type: 'spki' });
    const headerNames = tags.h.toLowerCase().split(':').map((name) => name.trim());
    const selected = selectHeaders(headers.filter((header) => header !== signature), headerNames);
    const emptySignature = { name: signature.name, value: signature.value.replace(/\bb=[^;]*/i, 'b=') };
    const verifier = createVerify('RSA-SHA256');
    verifier.update(selected.map(canonicalHeader).join('') + canonicalHeader(emptySignature));
    const valid = verifier.verify(key, tags.b.replace(/[ \t]/g, ''), 'base64');
    return { status: valid ? 'pass' : 'fail', reason: valid ? null : 'signature_mismatch', domain: tags.d, selector: tags.s };
  } catch {
    return fail('invalid_key_or_signature');
  }
}
