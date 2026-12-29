// What a mail client submitted, as the input of send(). The protocol server is in inbound-smtp.
import { createHash } from 'node:crypto';
import type { AddressObject, ParsedMail } from 'mailparser';
import { sendable } from './mailbox-rules.js';
import type { SendInput } from '../types/common.js';

const smtpError = (message: string, responseCode: number) => Object.assign(new Error(message), { responseCode });
const addresses = (field: AddressObject | AddressObject[] | undefined): string[] => [field ?? []].flat().flatMap((item) => item.value).flatMap((entry) => (entry.address ? [entry.address] : []));

// The envelope decides who receives; the headers only say which of them are visible.
export function toMessage(parsed: ParsedMail, mailFrom: string, recipients: string[]): Omit<SendInput, 'apiKey'> {
  const from = addresses(parsed.from);
  if (from.length !== 1 || from[0]!.toLowerCase() !== mailFrom.toLowerCase()) throw smtpError('From must be the single address given in MAIL FROM', 553);
  const wanted = new Map(recipients.map((address) => [address.toLowerCase(), address]));
  const take = (list: string[]) => list.flatMap((address) => {
    const found = wanted.get(address.toLowerCase());
    wanted.delete(address.toLowerCase());
    return found ? [found] : [];
  });
  const to = take(addresses(parsed.to));
  const cc = take(addresses(parsed.cc));
  const bcc = [...wanted.values()];
  if (!to.length) throw smtpError('at least one recipient must be named in To', 554);
  const headers: Record<string, string> = {};
  if (parsed.inReplyTo) headers['in-reply-to'] = parsed.inReplyTo;
  const references = [parsed.references ?? []].flat().join(' ');
  if (references) headers.references = references;
  const replyTo = addresses(parsed.replyTo)[0];
  const attachments = parsed.attachments.map((item, index) => sendable({ filename: item.filename ?? `attachment-${index + 1}`, contentType: item.contentType, content: item.content }));
  const id = parsed.messageId;
  return { from: from[0]!, to, ...(cc.length ? { cc } : {}), ...(bcc.length ? { bcc } : {}), ...(replyTo ? { replyTo } : {}),
    subject: parsed.subject ?? '', text: parsed.text ?? '', html: typeof parsed.html === 'string' ? parsed.html : '',
    ...(Object.keys(headers).length ? { headers } : {}), ...(attachments.length ? { attachments } : {}),
    // A client that retries after a lost answer sends the same Message-ID to the same people.
    ...(id ? { idempotencyKey: `smtp:${createHash('sha256').update(`${id}\n${[...recipients].sort().join('\n')}`).digest('hex')}` } : {}) };
}
