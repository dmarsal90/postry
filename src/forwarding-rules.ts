// Automatic forwarding shared by both backends. A forward is a new message from the mailbox, so it passes SPF, DKIM and
// DMARC as the project's own mail, and it only ever goes to an address whose owner handed back a code.
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { composeForward, type Source } from './mailbox-rules.js';
import { httpError, validateAddress } from './rules.js';
import type { SendInput } from '../types/common.js';

export const CONFIRM_MS = 24 * 60 * 60 * 1000;
export const MAX_CODE_ATTEMPTS = 5;
export const MAX_PER_MAILBOX = 5;
export const MAX_PER_HOUR = 100;
export const MAX_ATTEMPTS = 5;
export const CONFIRMATIONS_PER_DAY = 3;

export const destinationOf = (value: unknown): string => validateAddress(value, 'address').toLowerCase();
export const newCode = () => randomBytes(9).toString('base64url');
export const codeDigest = (code: string) => createHash('sha256').update(code).digest('hex');
export const codeMatches = (code: unknown, digest: string): boolean =>
  typeof code === 'string' && code.length <= 64 && timingSafeEqual(Buffer.from(codeDigest(code)), Buffer.from(digest));

export const confirmation = (mailbox: string, address: string, code: string, attempt: number, day: string) => ({
  from: mailbox, to: [address], subject: 'Confirm mail forwarding',
  text: `${mailbox} wants to forward its mail to this address.\n\nIf you agree, give this code to the person who asked: ${code}\nIt expires in 24 hours. If you did not expect this, ignore the message: nothing is forwarded without the code.`,
  headers: { 'x-loop': mailbox },
  // The key caps how often one address can be written to in a day.
  idempotencyKey: `fwdconfirm:${codeDigest(address).slice(0, 32)}:${day}:${attempt}`,
});

// Null for mail that must not be passed on: automatic answers and anything that has already been forwarded once.
export async function composeAutomaticForward(source: Source, address: string, key: string): Promise<Omit<SendInput, 'apiKey'> | null> {
  const parsed = await simpleParser(source.raw);
  const automatic = parsed.headers.get('auto-submitted');
  if (source.status === 'quarantined' || parsed.headers.has('x-loop') || (automatic && String(automatic).trim().toLowerCase() !== 'no')) return null;
  const { apiKey: _apiKey, ...message } = await composeForward(source, { id: '', to: [address], idempotencyKey: key });
  return { ...message, headers: { 'x-loop': source.mailboxAddress } };
}

// The confirmation code is for the destination alone: whoever asked for the forward must not read it back.
export const withholdCode = <T extends { text?: unknown; html?: unknown }>(idempotencyKey: string | null, message: T): T =>
  idempotencyKey?.startsWith('fwdconfirm:') ? { ...message, text: '', html: '' } : message;

export const localDestination = () => httpError('mail cannot be forwarded to an address this system receives');
