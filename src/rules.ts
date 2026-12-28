// Domain rules shared by both backends. Pure: no storage, no network.
import { createHash } from 'node:crypto';
import { normalizeInstant } from './access.js';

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
interface Unchecked { from?: unknown; to?: unknown; name?: unknown; subject?: unknown; text?: unknown; html?: unknown }
export interface MessageContent { from: string; to: string[]; subject: string; text: string; html: string }
export interface ThreadSource { subject: string; from?: string | null; references?: string[]; inReplyTo?: string | null; messageId?: string | null }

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
  const message = { from, to, subject, text, html };
  assertSize(message, 'message');
  return message;
}

export const payloadHash = ({ from, to, subject, text, html }: MessageContent) =>
  createHash('sha256').update(JSON.stringify({ from, to, subject, text, html })).digest('hex');

export function validateDraft({ from, to = [], subject = '', text = '', html = '' }: Unchecked): MessageContent {
  const sender = validateAddress(from, 'from');
  if (!Array.isArray(to) || to.length > 100) throw httpError('to must be an array of at most 100 addresses');
  to.forEach((recipient: unknown) => validateAddress(recipient, 'to[]'));
  if (!isHeader(subject) || typeof text !== 'string' || typeof html !== 'string') throw httpError('draft fields are invalid');
  const draft = { from: sender, to, subject, text, html };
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
