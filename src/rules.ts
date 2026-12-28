// Domain rules shared by both backends. Pure: no storage, no network.
import { createHash } from 'node:crypto';
import { normalizeInstant } from './access.js';
import { validateAttachments, type Attachment } from './attachment-rules.js';
import type { Envelope } from '../types/common.js';

export const MAX_MESSAGE_BYTES = 1024 * 1024;

export const httpError = (message: string, statusCode = 400) => Object.assign(new Error(message), { statusCode });
export const unauthorized = () => httpError('unauthorized', 401);

export function validateAddress(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.length > 320 || !/^[^\s<>@]+@[^\s<>@]+$/.test(value)) throw httpError(`${field} must be a valid email address`);
  return value;
}

export function assertKnownOptions(options: object, known: readonly string[], label: string): void {
  const unknown = Object.keys(options).find((key) => !known.includes(key));
  if (unknown !== undefined) throw new TypeError(`unknown ${label} option: ${unknown}`);
}

export function validateSuppressionReason(reason: unknown = 'manual'): 'manual' | 'complaint' {
  if (reason !== 'manual' && reason !== 'complaint') throw httpError('reason must be manual or complaint');
  return reason;
}

export const suppressedError = (addresses: string[]) => httpError(`recipient is suppressed: ${addresses[0]}`, 422);

export function validateLimit(limit: number): void {
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw httpError('limit must be an integer from 1 to 100');
}

export function validateIdempotencyKey(key: unknown): string | null {
  if (key === undefined || key === null) return null;
  if (typeof key !== 'string' || !key || key.length > 200 || /[\r\n]/.test(key)) throw httpError('idempotencyKey is invalid');
  return key;
}

const isHeader = (value: unknown): value is string => typeof value === 'string' && value.length <= 998 && !/[\r\n]/.test(value);
const assertSize = (value: unknown, label: string) => {
  if (Buffer.byteLength(JSON.stringify(value)) > MAX_MESSAGE_BYTES) throw httpError(`${label} exceeds 1 MiB`, 413);
};

// Caller-supplied fields before validation.
interface Unchecked { from?: unknown; to?: unknown; name?: unknown; subject?: unknown; text?: unknown; html?: unknown; cc?: unknown; bcc?: unknown; replyTo?: unknown; headers?: unknown; tags?: unknown; metadata?: unknown; sendAt?: unknown; attachments?: unknown }
export interface MessageContent extends Envelope { via?: { provider: 'google' | 'microsoft' | 'smtp'; account: string }; from: string; to: string[]; subject: string; text: string; html: string; attachments?: Attachment[] }
export interface ThreadSource { subject: string; from?: string | null; references?: string[]; inReplyTo?: string | null; messageId?: string | null }

// Anything else (From, Content-Type, DKIM-Signature, X-Postry-*...) is set by Postry and cannot be overridden.
const ALLOWED_HEADER = /^(?:x-(?!postry-)[a-z0-9-]{1,60}|list-id|list-unsubscribe|list-unsubscribe-post|in-reply-to|references)$/i;

// The stored and hashed form: fixed key order, and nothing at all for the parts that were not used.
export function envelopeOf({ cc, bcc, replyTo, headers, tags, metadata, sendAt }: Envelope): Envelope {
  return { ...(cc?.length ? { cc } : {}), ...(bcc?.length ? { bcc } : {}), ...(replyTo ? { replyTo } : {}),
    ...(headers && Object.keys(headers).length ? { headers } : {}), ...(tags?.length ? { tags } : {}),
    ...(metadata && Object.keys(metadata).length ? { metadata } : {}), ...(sendAt ? { sendAt } : {}) };
}

export const recipientsOf = ({ to, cc = [], bcc = [] }: { to: string[]; cc?: string[]; bcc?: string[] }): string[] => [...new Set([...to, ...cc, ...bcc])];

// Turns a stored row back into a message: `extra` is the JSON column that holds the envelope.
export function withEnvelope<T extends { extra?: unknown }>({ extra, ...row }: T): any {
  return { ...row, ...(typeof extra === 'string' ? JSON.parse(extra) : extra as object) };
}

function validateHeaders(headers: unknown): Record<string, string> | undefined {
  if (headers === undefined || headers === null) return undefined;
  if (typeof headers !== 'object' || Array.isArray(headers)) throw httpError('headers must be an object');
  const entries = Object.entries(headers as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b));
  if (entries.length > 20 || new Set(entries.map(([name]) => name.toLowerCase())).size !== entries.length) throw httpError('headers allow 20 distinct names');
  for (const [name, value] of entries) {
    if (!ALLOWED_HEADER.test(name)) throw httpError(`header ${name.slice(0, 80)} is not allowed`);
    if (typeof value !== 'string' || !/^[\x20-\x7e]{1,900}$/.test(value)) throw httpError(`header ${name} must be printable ASCII of at most 900 characters`);
  }
  return Object.fromEntries(entries) as Record<string, string>;
}

const LABEL = /^[A-Za-z0-9_.-]{1,50}$/;
const MAX_SCHEDULE_MS = 365 * 86_400_000;

// Labels for the sender's own use: stored and returned, never written into the message.
function validateTags(tags: unknown): string[] | undefined {
  if (tags === undefined || tags === null) return undefined;
  if (!Array.isArray(tags) || tags.length > 10 || !tags.every((tag) => typeof tag === 'string' && LABEL.test(tag))) throw httpError('tags must be at most 10 short labels');
  return tags as string[];
}

function validateMetadata(metadata: unknown): Record<string, string> | undefined {
  if (metadata === undefined || metadata === null) return undefined;
  const entries = typeof metadata === 'object' && !Array.isArray(metadata) ? Object.entries(metadata as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b)) : null;
  if (!entries || entries.length > 20 || !entries.every(([key, value]) => LABEL.test(key) && typeof value === 'string' && value.length <= 500)) {
    throw httpError('metadata must be at most 20 short keys with text values of up to 500 characters');
  }
  return Object.fromEntries(entries) as Record<string, string>;
}

function validateSendAt(sendAt: unknown): string | undefined {
  const time = normalizeInstant(sendAt, 'sendAt');
  if (time && Date.parse(time) > Date.now() + MAX_SCHEDULE_MS) throw httpError('sendAt cannot be more than a year ahead');
  return time ?? undefined;
}

// The moment a message must wait for, or null when it is due now.
export const dueAt = ({ sendAt }: Envelope): string | null => (sendAt && Date.parse(sendAt) > Date.now() ? sendAt : null);

function validateEnvelope({ cc, bcc, replyTo, headers, tags, metadata, sendAt }: Unchecked, to: unknown[]): Envelope {
  for (const [field, list] of [['cc', cc], ['bcc', bcc]] as const) {
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) throw httpError(`${field} must be an array of addresses`);
    list.forEach((recipient: unknown) => validateAddress(recipient, `${field}[]`));
  }
  if (to.length + ((cc as string[] | undefined)?.length ?? 0) + ((bcc as string[] | undefined)?.length ?? 0) > 100) throw httpError('to, cc and bcc allow 100 addresses in total');
  if (replyTo !== undefined && replyTo !== null) validateAddress(replyTo, 'replyTo');
  return envelopeOf({ cc, bcc, replyTo, headers: validateHeaders(headers), tags: validateTags(tags), metadata: validateMetadata(metadata), sendAt: validateSendAt(sendAt) } as Envelope);
}

export function validateMessage(input: any): MessageContent {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw httpError('message must be an object');
  const from = validateAddress(input.from, 'from');
  const to = input.to;
  if (!Array.isArray(to) || to.length < 1 || to.length > 100) throw httpError('to must contain 1 to 100 addresses');
  to.forEach((recipient: unknown) => validateAddress(recipient, 'to[]'));
  const { subject } = input;
  if (!isHeader(subject)) throw httpError('subject is invalid');
  const text = input.text ?? '';
  const html = input.html ?? '';
  if (typeof text !== 'string' || typeof html !== 'string') throw httpError('text and html must be strings');
  if (!text && !html) throw httpError('text or html is required');
  const message = { from, to, subject, text, html, ...validateEnvelope(input, to) };
  assertSize(message, 'message');
  const attachments = validateAttachments(input.attachments);
  return attachments ? { ...message, attachments } : message;
}

export const payloadHash = (message: MessageContent) => {
  const { from, to, subject, text, html } = message;
  const attachments = message.attachments?.map(({ filename, contentType, sha256 }) => [filename, contentType, sha256]);
  return createHash('sha256').update(JSON.stringify({ from, to, subject, text, html, ...envelopeOf(message), attachments })).digest('hex');
};

export function validateDraft(input: Unchecked): MessageContent {
  // Saying no is better than dropping the files without a word.
  if (input.attachments !== undefined) throw httpError('drafts do not support attachments');
  const { from, to = [], subject = '', text = '', html = '' } = input;
  const sender = validateAddress(from, 'from');
  if (!Array.isArray(to) || to.length > 100) throw httpError('to must be an array of at most 100 addresses');
  to.forEach((recipient: unknown) => validateAddress(recipient, 'to[]'));
  if (!isHeader(subject) || typeof text !== 'string' || typeof html !== 'string') throw httpError('draft fields are invalid');
  const draft = { from: sender, to, subject, text, html, ...validateEnvelope(input, to) };
  assertSize(draft, 'draft');
  return draft;
}

export function validateTemplate({ name, subject, text = '', html = '' }: Unchecked) {
  if (typeof name !== 'string' || !name.trim() || name.length > 100 || !isHeader(subject) ||
      typeof text !== 'string' || typeof html !== 'string' || (!text && !html)) throw httpError('template fields are invalid');
  return { name: name.trim(), subject, text, html };
}

const ENTITIES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function renderTemplate(template: { subject: string; text: string; html: string }, variables: unknown) {
  let renderedBytes = 0;
  const interpolate = (value: string, escape: boolean) => value.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_, path: string) => {
    const raw = path.split('.').reduce<any>((object, part) => (object != null && Object.hasOwn(Object(object), part) ? object[part] : undefined), variables);
    const text = raw == null ? '' : String(raw);
    const replacement = escape ? text.replace(/[&<>"']/g, (char) => ENTITIES[char]!) : text;
    renderedBytes += Buffer.byteLength(replacement);
    if (renderedBytes > MAX_MESSAGE_BYTES) throw httpError('rendered template exceeds 1 MiB', 413);
    return replacement;
  });
  const subject = interpolate(template.subject, false);
  if (!isHeader(subject)) throw httpError('rendered template subject is invalid');
  return { subject, text: interpolate(template.text, false), html: interpolate(template.html, true) };
}

export const MAX_TEMPLATE_VERSIONS = 50;

export function validateVersion(version: unknown): number | null {
  if (version === undefined || version === null) return null;
  if (!Number.isInteger(version) || (version as number) < 1) throw httpError('version must be a positive integer');
  return version as number;
}

export function assertVariables(variables: unknown): void {
  if (!variables || typeof variables !== 'object' || Array.isArray(variables)) throw httpError('variables must be an object');
}

export function groupThreads<T extends ThreadSource>(messages: T[], limit: number) {
  const threads = new Map<string, { id: string; subject: string; messages: T[] }>();
  for (const message of messages) {
    const id = message.references?.[0] ?? message.inReplyTo ?? message.messageId ??
      `${message.from ?? ''}:${message.subject.trim().toLowerCase().replace(/^(re|fw|fwd):\s*/i, '')}`;
    const thread = threads.get(id) ?? { id, subject: message.subject, messages: [] };
    thread.messages.push(message);
    threads.set(id, thread);
  }
  return [...threads.values()].slice(0, limit);
}

// `before` alone cannot split rows that share a millisecond; `beforeId` (the last row of the page) does.
export function pageCursor(before: unknown, beforeId?: unknown): { time: string | null; id: string | null } {
  const time = normalizeInstant(before, 'before');
  if (beforeId === undefined || beforeId === null) return { time, id: null };
  if (!time || typeof beforeId !== 'string' || !beforeId || beforeId.length > 200) throw httpError('beforeId requires before and must be an id');
  return { time, id: beforeId };
}
