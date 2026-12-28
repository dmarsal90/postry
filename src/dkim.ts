import { createSign, createVerify, createHash, createPublicKey, type KeyLike } from 'node:crypto';
import { resolveTxt as dnsResolveTxt } from 'node:dns/promises';

const CRLF = Buffer.from('\r\n');

interface Header { name: string; raw: string; value: string }
type Tags = Record<string, string>;
type ResolveTxt = (name: string) => Promise<Array<string[] | string>>;
export interface DkimResult { status: string; reason?: string | null; domain?: string; selector?: string }
export interface DkimSignerOptions { domain: string; selector: string; privateKey: KeyLike; headers?: string[]; canonicalization?: string }

function splitMessage(raw: string | Buffer): { headers: Header[]; body: Buffer } {
  const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  let separator = bytes.indexOf('\r\n\r\n');
  let delimiterLength = 4;
  if (separator < 0) { separator = bytes.indexOf('\n\n'); delimiterLength = 2; }
  if (separator < 0) { separator = bytes.length; delimiterLength = 0; }
  const physical = bytes.subarray(0, separator).toString('latin1').split(/\r?\n/);
  const headers: Header[] = [];
  for (const line of physical) {
    if (/^[ \t]/.test(line) && headers.length) {
      headers.at(-1)!.raw += `\r\n${line}`;
      headers.at(-1)!.value += ` ${line.trim()}`;
      continue;
    }
    const colon = line.indexOf(':');
    // trim() is linear; an end-anchored whitespace regex is quadratic on hostile input.
    if (colon > 0) headers.push({ name: line.slice(0, colon).trim(), raw: line, value: line.slice(colon + 1).trim() });
  }
  return { headers, body: bytes.subarray(separator + delimiterLength) };
}

function canonicalBody(body: Buffer, mode = 'relaxed'): Buffer {
  const input = Buffer.isBuffer(body) ? body : Buffer.from(body);
  if (!['simple', 'relaxed'].includes(mode)) throw new TypeError('unsupported DKIM body canonicalization');
  // Walk bytes once. This avoids regex backtracking on adversarial long lines.
  const lines: Buffer[] = [];
  let lineStart = 0;
  for (let i = 0; i < input.length; i += 1) {
    if (input[i] !== 10) continue;
    const end = i > lineStart && input[i - 1] === 13 ? i - 1 : i;
    let line = input.subarray(lineStart, end);
    if (mode === 'relaxed') {
      const compact = Buffer.allocUnsafe(line.length);
      let out = 0; let pendingSpace = false;
      for (const byte of line) {
        if (byte === 32 || byte === 9) { pendingSpace = true; continue; }
        if (pendingSpace) compact[out++] = 32;
        compact[out++] = byte!; pendingSpace = false;
      }
      line = compact.subarray(0, out);
    }
    lines.push(line);
    lineStart = i + 1;
  }
  if (lineStart < input.length) lines.push(input.subarray(lineStart));
  while (lines.length && lines.at(-1)!.length === 0) lines.pop();
  if (!lines.length) return mode === 'relaxed' ? Buffer.alloc(0) : CRLF;
  return Buffer.concat(lines.flatMap((line) => [line, CRLF]));
}

// Empties the b= value and leaves every other byte, including folding, untouched.
function withoutSignatureValue(value: string): string {
  return value.split(';').map((part) => (/^\s*b\s*=/.test(part) ? part.slice(0, part.indexOf('=') + 1) : part)).join(';');
}

// RFC 6376 3.7: DKIM-Signature is canonicalized with b= emptied and without a terminating CRLF.
function canonicalHeader(header: Header, mode: string, signature = false): Buffer {
  const colon = header.raw.indexOf(':');
  if (mode === 'simple') {
    const text = signature ? `${header.raw.slice(0, colon + 1)}${withoutSignatureValue(header.raw.slice(colon + 1))}` : header.raw;
    return Buffer.from(signature ? text : `${text}\r\n`, 'latin1');
  }
  let value = header.raw.slice(colon + 1).replace(/\r\n(?=[ \t])/g, '');
  if (signature) value = withoutSignatureValue(value);
  let compact = ''; let pending = false;
  for (const c of value) {
    if (c === ' ' || c === '\t') { pending = true; continue; }
    if (pending && compact) compact += ' ';
    compact += c; pending = false;
  }
  return Buffer.from(`${header.name.toLowerCase()}:${compact}${signature ? '' : '\r\n'}`, 'latin1');
}

// Each name takes the next unused instance from the bottom; linear in headers plus names.
function selectHeaders(headers: Header[], names: string[], excluded?: Header): Header[] {
  const byName = new Map<string, Header[]>();
  for (const header of headers) {
    if (header === excluded) continue;
    const key = header.name.toLowerCase();
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key)!.push(header);
  }
  return names.map((name) => byName.get(name)?.pop()).filter((header): header is Header => Boolean(header));
}

function tagsOf(value: string): Tags | null {
  const result: Tags = Object.create(null);
  for (const part of value.split(';')) {
    const index = part.indexOf('=');
    if (index < 0) continue;
    const name = part.slice(0, index).trim().toLowerCase();
    if (!name || Object.hasOwn(result, name)) return null;
    result[name] = part.slice(index + 1).trim();
  }
  return result;
}

export function createDkimSigner({ domain, selector, privateKey, headers = ['from', 'to', 'subject', 'date', 'message-id', 'mime-version', 'content-type', 'content-transfer-encoding', 'cc', 'reply-to', 'list-unsubscribe', 'list-unsubscribe-post'], canonicalization = 'relaxed/relaxed' }: DkimSignerOptions) {
  if (typeof domain !== 'string' || !/^[a-z0-9.-]+$/i.test(domain) || typeof selector !== 'string' || !/^[a-z0-9_-]+$/i.test(selector)) throw new TypeError('DKIM domain or selector is invalid');
  if (!privateKey) throw new TypeError('DKIM privateKey is required');
  const [headerMode, bodyMode] = canonicalization.split('/');
  if (!['simple', 'relaxed'].includes(headerMode) || !['simple', 'relaxed'].includes(bodyMode)) throw new TypeError('canonicalization must be simple/simple, simple/relaxed, relaxed/simple or relaxed/relaxed');
  const signedHeaders = headers.map((name) => name.toLowerCase());
  return { sign(raw: string | Buffer): string {
    const parsed = splitMessage(raw);
    if (!signedHeaders.includes('from')) throw new TypeError('DKIM signatures must cover From');
    // Oversign From so that adding another one invalidates the signature.
    const names = [...signedHeaders, 'from'];
    const selected = selectHeaders(parsed.headers, names);
    const bodyHash = createHash('sha256').update(canonicalBody(parsed.body, bodyMode)).digest('base64');
    const tagValue = `v=1; a=rsa-sha256; c=${canonicalization}; d=${domain.toLowerCase()}; s=${selector}; h=${names.join(':')}; bh=${bodyHash}; b=`;
    const signatureHeader = { name: 'DKIM-Signature', raw: `DKIM-Signature: ${tagValue}`, value: tagValue };
    const signer = createSign('RSA-SHA256');
    signer.update(Buffer.concat([...selected.map((header) => canonicalHeader(header, headerMode)), canonicalHeader(signatureHeader, headerMode, true)]));
    const signature = signer.sign(privateKey, 'base64');
    return `DKIM-Signature: ${tagValue}${signature}\r\n${raw}`;
  } };
}

const MAX_SIGNATURES = 5;

const canonicalizationOf = (tags: Tags): [string, string] => {
  const [headerMode, bodyMode = 'simple'] = (tags.c ?? 'simple/simple').toLowerCase().split('/');
  return [headerMode, bodyMode];
};

// Everything that can be decided from the signature header alone.
function tagRejection(tags: Tags | null, headerNames: string[]): string | null {
  if (!tags || tags.v !== '1' || tags.a !== 'rsa-sha256' || !tags.d || !tags.s || !tags.bh || !tags.b || !headerNames.includes('from')) return 'unsupported_signature';
  const [headerMode, bodyMode] = canonicalizationOf(tags);
  if (!['simple', 'relaxed'].includes(headerMode) || !['simple', 'relaxed'].includes(bodyMode)) return 'unsupported_signature';
  if (tags.x !== undefined && !(/^\d{1,12}$/.test(tags.x) && Number(tags.x) * 1000 > Date.now())) return 'signature_expired';
  if (tags.i !== undefined) {
    const identity = tags.i.slice(tags.i.lastIndexOf('@') + 1).toLowerCase();
    if (identity !== tags.d.toLowerCase() && !identity.endsWith(`.${tags.d.toLowerCase()}`)) return 'identity_outside_domain';
  }
  return null;
}

async function checkSignature(signature: Header, { headers, bodyHash, resolveTxt }: { headers: Header[]; bodyHash: (mode: string) => string; resolveTxt: ResolveTxt }): Promise<DkimResult> {
  const parsedTags = tagsOf(signature.value);
  const fail = (reason: string): DkimResult => ({ status: 'fail', reason, domain: parsedTags?.d, selector: parsedTags?.s });
  const headerNames = parsedTags?.h?.toLowerCase().split(':').map((name) => name.trim()).filter(Boolean) ?? [];
  const rejection = tagRejection(parsedTags, headerNames);
  if (rejection) return fail(rejection);
  const tags = parsedTags!; // tagRejection refused a missing tag list
  const [headerMode, bodyMode] = canonicalizationOf(tags);
  if (bodyHash(bodyMode) !== tags.bh!.replace(/\s/g, '')) return fail('body_hash_mismatch');
  let txt;
  try { txt = await resolveTxt(`${tags.s}._domainkey.${tags.d}`); }
  catch (error) { return { status: 'temperror', reason: (error as NodeJS.ErrnoException).code ?? 'DNS_LOOKUP_FAILED', domain: tags.d, selector: tags.s }; }
  const records = txt.map((parts) => Array.isArray(parts) ? parts.join('') : String(parts)).filter((value) => /^(?:v=DKIM1\s*(?:;|$)|(?![\s\S]*\bv=)[\s\S]*\bp=)/i.test(value));
  if (records.length !== 1) return fail(records.length ? 'multiple_key_records' : 'key_not_found');
  const keyTags = tagsOf(records[0]!);
  if (!keyTags?.p) return fail('key_revoked_or_missing');
  if ((keyTags.k ?? 'rsa').toLowerCase() !== 'rsa' || (keyTags.h && !keyTags.h.toLowerCase().split(':').map((name) => name.trim()).includes('sha256'))) return fail('weak_or_unsupported_key');
  try {
    const key = createPublicKey({ key: Buffer.from(keyTags.p, 'base64'), format: 'der', type: 'spki' });
    // RFC 8301: verifiers must not accept RSA keys below 1024 bits.
    if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails!.modulusLength! < 1024) return fail('weak_or_unsupported_key');
    const selected = selectHeaders(headers, headerNames, signature);
    const verifier = createVerify('RSA-SHA256');
    verifier.update(Buffer.concat([...selected.map((header) => canonicalHeader(header, headerMode)), canonicalHeader(signature, headerMode, true)]));
    if (verifier.verify(key, tags.b!.replace(/\s/g, ''), 'base64')) return { status: 'pass', reason: null, domain: tags.d, selector: tags.s };
    return fail('signature_mismatch');
  } catch { return fail('invalid_key_or_signature'); }
}

export async function verifyDkim(raw: string | Buffer, { resolveTxt = dnsResolveTxt }: { resolveTxt?: ResolveTxt } = {}): Promise<DkimResult> {
  const { headers, body } = splitMessage(raw);
  const signatures = headers.filter((header) => header.name.toLowerCase() === 'dkim-signature');
  if (!signatures.length) return { status: 'none' };
  if (headers.filter((header) => header.name.toLowerCase() === 'from').length !== 1) return { status: 'fail', reason: 'invalid_from_header_count' };
  const bodyHashes = new Map<string, string>();
  const bodyHash = (mode: string): string => {
    if (!bodyHashes.has(mode)) bodyHashes.set(mode, createHash('sha256').update(canonicalBody(body, mode)).digest('base64'));
    return bodyHashes.get(mode)!;
  };
  let last: DkimResult = { status: 'fail', reason: 'unsupported_signature' };
  for (const signature of signatures.slice(0, MAX_SIGNATURES)) {
    last = await checkSignature(signature, { headers, bodyHash, resolveTxt });
    if (last.status === 'pass') break;
  }
  return last;
}
