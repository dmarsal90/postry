// Mailbox use shared by both backends: filters, changes, and how a reply or a forward is composed.
import { simpleParser, type AddressObject, type ParsedMail } from 'mailparser';
import { normalizeInstant } from './access.js';
import type { Attachment } from './attachment-rules.js';
import { inboundAttachments } from './attachments.js';
import { httpError, validateAddress } from './rules.js';
import type { ForwardInput, InboundChanges, InboundFilters, ReplyInput, SendInput } from '../types/common.js';

const label = (value: unknown, field: string): string => {
  if (typeof value !== 'string' || !value.trim() || value.length > 100 || /[\u0000-\u001f\u007f]/.test(value)) throw httpError(`${field} must be 1 to 100 characters`);
  return value.trim();
};
const term = (value: unknown, field: string): string => label(value, field).toLowerCase();

export interface Filters { folder?: string; label?: string; unread?: boolean; from?: string; subject?: string; since?: string; until?: string }

export function validateFilters({ folder, label: tag, unread, from, subject, since, until }: InboundFilters): Filters {
  const given = (value: unknown) => value !== undefined && value !== null;
  if (given(unread) && typeof unread !== 'boolean') throw httpError('unread must be true or false');
  return {
    ...(given(folder) ? { folder: label(folder, 'folder') } : {}), ...(given(tag) ? { label: label(tag, 'label') } : {}),
    ...(given(unread) ? { unread } : {}), ...(given(from) ? { from: term(from, 'from') } : {}), ...(given(subject) ? { subject: term(subject, 'subject') } : {}),
    ...(given(since) ? { since: normalizeInstant(since, 'since')! } : {}), ...(given(until) ? { until: normalizeInstant(until, 'until')! } : {}),
  };
}

export function validateChanges({ read, folder, labels }: InboundChanges): { read?: boolean; folder?: string; labels?: string[] } {
  if (read === undefined && folder === undefined && labels === undefined) throw httpError('read, folder or labels is required');
  if (read !== undefined && typeof read !== 'boolean') throw httpError('read must be true or false');
  if (labels !== undefined && (!Array.isArray(labels) || labels.length > 20)) throw httpError('labels must be a list of at most 20');
  return { ...(read === undefined ? {} : { read }), ...(folder === undefined ? {} : { folder: label(folder, 'folder') }),
    ...(labels === undefined ? {} : { labels: [...new Set(labels.map((item) => label(item, 'labels[]')))] }) };
}

export interface Source { raw: Buffer; status: string; mailboxAddress: string }

// What arrived may carry names and types Postry would not send; the bytes travel unchanged.
function sendable({ filename, contentType, content }: Attachment) {
  let name = filename.replace(/[\\/\u0000-\u001f\u007f]/g, '_');
  while (Buffer.byteLength(name) > 100) name = name.slice(1);
  return { filename: name === '.' || name === '..' ? 'attachment' : name,
    contentType: contentType.length <= 100 && /^(?!multipart\/|message\/)[\w.+-]+\/[\w.+-]+$/i.test(contentType) ? contentType : 'application/octet-stream', content };
}

async function original({ raw, status }: Source): Promise<ParsedMail> {
  // Nothing held back may travel further on Postry's say-so.
  if (status === 'quarantined') throw httpError('a quarantined message cannot be answered or forwarded', 409);
  return simpleParser(raw);
}

const addressesOf = (field: AddressObject | AddressObject[] | undefined): string[] => [field ?? []].flat().flatMap((item) => item.value)
  .map((entry) => entry.address ?? '').filter((address) => { try { return Boolean(validateAddress(address, 'address')); } catch { return false; } });

const prefixed = (prefix: 'Re' | 'Fwd', subject: string): string => {
  const clean = subject.replace(/[\r\n]+/g, ' ').trim();
  return (clean.toLowerCase().startsWith(`${prefix.toLowerCase()}:`) ? clean : `${prefix}: ${clean}`).slice(0, 998);
};

// Only well formed ids are repeated back, and only as many as a header can hold.
function threadHeaders(parsed: ParsedMail): Record<string, string> {
  const id = (value: string) => /^<[\x21-\x3b\x3d\x3f-\x7e]{1,250}>$/.test(value);
  const messageId = parsed.messageId;
  if (!messageId || !id(messageId)) return {};
  const chain = [...[parsed.references ?? []].flat().filter(id), messageId];
  while (chain.join(' ').length > 900) chain.shift();
  return { 'in-reply-to': messageId, references: chain.join(' ') };
}

export async function composeReply(source: Source, input: ReplyInput): Promise<SendInput> {
  const parsed = await original(source);
  const from = input.from ?? source.mailboxAddress;
  const answerTo = addressesOf(parsed.replyTo);
  const to = answerTo.length ? answerTo : addressesOf(parsed.from);
  if (!to.length) throw httpError('the original message has no address to answer', 422);
  const own = new Set([from, source.mailboxAddress, ...to].map((address) => address.toLowerCase()));
  const cc = input.replyAll ? [...new Set([...addressesOf(parsed.to), ...addressesOf(parsed.cc)])].filter((address) => !own.has(address.toLowerCase())) : [];
  return { apiKey: input.apiKey, idempotencyKey: input.idempotencyKey, from, to, ...(cc.length ? { cc } : {}),
    subject: prefixed('Re', parsed.subject ?? ''), text: input.text ?? '', html: input.html ?? '', headers: threadHeaders(parsed) };
}

export async function composeForward(source: Source, input: ForwardInput): Promise<SendInput> {
  const parsed = await original(source);
  const quoted = ['---------- Forwarded message ----------', `From: ${parsed.from?.text ?? ''}`, `Date: ${parsed.date?.toISOString() ?? ''}`,
    `Subject: ${parsed.subject ?? ''}`, `To: ${[parsed.to ?? []].flat().map((item) => item.text).join(', ')}`, '', parsed.text ?? ''].join('\n');
  const attachments = (await inboundAttachments(source.raw)).map(sendable);
  return { apiKey: input.apiKey, idempotencyKey: input.idempotencyKey, from: input.from ?? source.mailboxAddress, to: input.to,
    subject: prefixed('Fwd', parsed.subject ?? ''), text: input.text ? `${input.text}\n\n${quoted}` : quoted, ...(attachments.length ? { attachments } : {}) };
}
