import { createSign, createVerify, createHash, createPublicKey } from 'node:crypto';
import { resolveTxt as dnsResolveTxt } from 'node:dns/promises';

const CRLF = Buffer.from('\r\n');

function splitMessage(raw) {
  const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  let separator = bytes.indexOf(Buffer.from('\r\n\r\n'));
  let delimiterLength = 4;
  if (separator < 0) { separator = bytes.indexOf(Buffer.from('\n\n')); delimiterLength = 2; }
  if (separator < 0) throw new TypeError('MIME message has no header/body separator');
  const headerBytes = bytes.subarray(0, separator);
  const physical = headerBytes.toString('latin1').split(/\r?\n/);
  const headers = [];
  for (const line of physical) {
    if (/^[ \t]/.test(line) && headers.length) {
      headers.at(-1).raw += `\r\n${line}`;
      headers.at(-1).value += ` ${line.trimStart()}`;
    }
    else {
      const colon = line.indexOf(':');
      if (colon > 0) headers.push({ name: line.slice(0, colon), raw: line, value: line.slice(colon + 1).replace(/^(?:[ \t])*/, '').replace(/(?:[ \t])*$/, '') });
    }
  }
  return { headers, body: bytes.subarray(separator + delimiterLength) };
}

function canonicalBody(body, mode = 'relaxed') {
  const input = Buffer.isBuffer(body) ? body : Buffer.from(body);
  if (!['simple', 'relaxed'].includes(mode)) throw new TypeError('unsupported DKIM body canonicalization');
  // Walk bytes once. This avoids regex backtracking on adversarial long lines.
  const lines = [];
  let lineStart = 0;
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] !== 10) continue;
    const end = i > lineStart && input[i - 1] === 13 ? i - 1 : i;
    let line = input.subarray(lineStart, end);
    if (mode === 'relaxed') {
      let first = 0; let last = line.length;
      while (first < last && (line[first] === 32 || line[first] === 9)) first += 1;
      while (last > first && (line[last - 1] === 32 || line[last - 1] === 9)) last -= 1;
      const compact = Buffer.allocUnsafe(last - first);
      let out = 0; let pendingSpace = false;
      for (let j = first; j < last; j += 1) {
        const byte = line[j];
        if (byte === 32 || byte === 9) { pendingSpace = true; continue; }
        if (pendingSpace && out) compact[out++] = 32;
        compact[out++] = byte; pendingSpace = false;
      }
      line = compact.subarray(0, out);
    }
    lines.push(line);
    lineStart = i + 1;
  }
  if (lineStart < input.length) lines.push(input.subarray(lineStart));
  while (lines.length && lines.at(-1).length === 0) lines.pop();
  if (!lines.length) return CRLF;
  return Buffer.concat(lines.flatMap((line) => [line, CRLF]));
}

function canonicalHeader(header, mode = 'relaxed', signature = false) {
  if (mode === 'simple') {
    let bytes = Buffer.from(header.raw, 'latin1');
    // RFC 6376 §3.7: the DKIM-Signature field is canonicalized with b= emptied,
    // and its canonicalized value has no terminating CRLF.
    if (signature) {
      const text = bytes.toString('latin1');
      const colon = text.indexOf(':');
      const value = text.slice(colon + 1).replace(/\r\n[ \t]+/g, ' ');
      const empty = value.replace(/(\bb\s*=)[^;]*/i, '$1');
      bytes = Buffer.from(`${text.slice(0, colon + 1)}${empty}`, 'latin1');
    }
    return signature ? bytes : Buffer.concat([bytes, CRLF]);
  }
  if (mode !== 'relaxed') throw new TypeError('unsupported DKIM header canonicalization');
  let value = header.raw.slice(header.raw.indexOf(':') + 1).replace(/\r\n[ \t]+/g, ' ');
  if (signature) value = value.replace(/(\bb\s*=)[^;]*/i, '$1');
  // Trim and compress WSP with a linear scan, including WSP around the colon.
  let start = 0; let end = value.length;
  while (start < end && /[ \t]/.test(value[start])) start += 1;
  while (end > start && /[ \t]/.test(value[end - 1])) end -= 1;
  let compact = ''; let pending = false;
  for (let i = start; i < end; i += 1) {
    const c = value[i];
    if (c === ' ' || c === '\t') { pending = true; continue; }
    if (pending && compact) compact += ' ';
    compact += c; pending = false;
  }
  const result = `${header.name.toLowerCase()}:${compact}`;
  return Buffer.from(signature ? result : `${result}\r\n`, 'latin1');
}

function selectHeaders(headers, names) {
  const used = new Set(); const selected = [];
  for (const name of names) {
    const index = headers.findLastIndex((header, candidate) => header.name.toLowerCase() === name && !used.has(candidate));
    if (index < 0) continue;
    used.add(index); selected.push(headers[index]);
  }
  return selected;
}

function tagsOf(value) {
  const result = Object.create(null);
  for (const part of value.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const name = part.slice(0, index).trim().toLowerCase();
    if (!name || Object.hasOwn(result, name)) return null;
    result[name] = part.slice(index + 1).trim();
  }
  return result;
}

export function createDkimSigner({ domain, selector, privateKey, headers = ['from', 'to', 'subject', 'date', 'message-id', 'mime-version', 'content-type', 'content-transfer-encoding'], canonicalization = 'relaxed/relaxed' }) {
  if (typeof domain !== 'string' || !/^[a-z0-9.-]+$/i.test(domain) || typeof selector !== 'string' || !/^[a-z0-9_-]+$/i.test(selector)) throw new TypeError('DKIM domain or selector is invalid');
  if (!privateKey) throw new TypeError('DKIM privateKey is required');
  const [headerMode, bodyMode] = canonicalization.split('/');
  if (!['simple', 'relaxed'].includes(headerMode) || !['simple', 'relaxed'].includes(bodyMode)) throw new TypeError('canonicalization must be simple/simple, simple/relaxed, relaxed/simple or relaxed/relaxed');
  const signedHeaders = headers.map((name) => name.toLowerCase());
  return { sign(raw) {
    const parsed = splitMessage(raw);
    if (!signedHeaders.includes('from')) throw new TypeError('DKIM signatures must cover From');
    const selected = selectHeaders(parsed.headers, signedHeaders);
    const bodyHash = createHash('sha256').update(canonicalBody(parsed.body, bodyMode)).digest('base64');
    const tagValue = `v=1; a=rsa-sha256; c=${canonicalization}; d=${domain.toLowerCase()}; s=${selector}; h=${signedHeaders.join(':')}; bh=${bodyHash}; b=`;
    const signatureHeader = { name: 'DKIM-Signature', raw: `DKIM-Signature: ${tagValue}`, value: tagValue };
    const signer = createSign('RSA-SHA256');
    signer.update(Buffer.concat([...selected.map((header) => canonicalHeader(header, headerMode)), canonicalHeader(signatureHeader, headerMode, true)]));
    const signature = signer.sign(privateKey, 'base64');
    return `DKIM-Signature: ${tagValue}${signature}\r\n${raw}`;
  } };
}

export async function verifyDkim(raw, { resolveTxt = dnsResolveTxt } = {}) {
  const { headers, body } = splitMessage(raw);
  const signatures = headers.filter((header) => header.name.toLowerCase() === 'dkim-signature');
  if (!signatures.length) return { status: 'none' };
  let last = { status: 'fail', reason: 'unsupported_signature' };
  for (const signature of signatures) {
    const tags = tagsOf(signature.value);
    const fail = (reason) => ({ status: 'fail', reason, domain: tags?.d, selector: tags?.s });
    if (!tags || tags.v !== '1' || tags.a !== 'rsa-sha256' || !tags.d || !tags.s || !tags.h || !tags.bh || !tags.b || !tags.h.toLowerCase().split(':').some((name) => name.trim() === 'from')) { last = fail('unsupported_signature'); continue; }
    const canonicalization = (tags.c ?? 'simple/simple').toLowerCase();
    const [headerMode, bodyMode] = canonicalization.split('/');
    if (!['simple', 'relaxed'].includes(headerMode) || !['simple', 'relaxed'].includes(bodyMode)) { last = fail('unsupported_signature'); continue; }
    if (createHash('sha256').update(canonicalBody(body, bodyMode)).digest('base64') !== tags.bh.replace(/[ \t]/g, '')) { last = fail('body_hash_mismatch'); continue; }
    let txt;
    try { txt = await resolveTxt(`${tags.s}._domainkey.${tags.d}`); }
    catch (error) { return { status: 'temperror', reason: error.code ?? 'DNS_LOOKUP_FAILED', domain: tags.d, selector: tags.s }; }
    const records = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts)).filter((value) => /^v=DKIM1(?:\s|;|$)/i.test(value));
    if (records.length !== 1) { last = fail(records.length ? 'multiple_key_records' : 'key_not_found'); continue; }
    const keyTags = tagsOf(records[0]);
    if (!keyTags?.p) { last = fail('key_revoked_or_missing'); continue; }
    try {
      const key = createPublicKey({ key: Buffer.from(keyTags.p, 'base64'), format: 'der', type: 'spki' });
      const headerNames = tags.h.toLowerCase().split(':').map((name) => name.trim()).filter(Boolean);
      const selected = selectHeaders(headers.filter((header) => header !== signature), headerNames);
      const emptySignature = { name: signature.name, raw: signature.raw, value: signature.value };
      const signedHeaders = Buffer.concat([...selected.map((header) => canonicalHeader(header, headerMode)), canonicalHeader(emptySignature, headerMode, true)]);
      const signatureBytes = tags.b.replace(/[ \t]/g, '');
      const verify = (signed) => {
        const verifier = createVerify('RSA-SHA256');
        verifier.update(signed);
        return verifier.verify(key, signatureBytes, 'base64');
      };
      // Accept the widespread legacy variant that signs the terminating CRLF
      // on DKIM-Signature; RFC 6376 §3.7 remains the signer behavior.
      const valid = verify(signedHeaders) || verify(Buffer.concat([signedHeaders, CRLF]));
      if (valid) return { status: 'pass', reason: null, domain: tags.d, selector: tags.s };
      last = fail('signature_mismatch');
    } catch { last = fail('invalid_key_or_signature'); }
  }
  return last;
}
