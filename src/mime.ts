import { randomUUID } from 'node:crypto';
import type { DkimSigner } from '../types/common.js';

function addressValue(value: unknown): string {
  const text = String(value);
  if (/[\r\n\0<>]/.test(text) || !/^[^\s@]+@[^\s@]+$/.test(text)) throw new TypeError('MIME address is invalid');
  return text;
}

function encodedWords(value: string): string {
  const words: string[] = [];
  let chunk = '';
  for (const character of value) {
    if (Buffer.byteLength(chunk + character) > 42 && chunk) {
      words.push(`=?UTF-8?B?${Buffer.from(chunk).toString('base64')}?=`);
      chunk = '';
    }
    chunk += character;
  }
  if (chunk) words.push(`=?UTF-8?B?${Buffer.from(chunk).toString('base64')}?=`);
  return words.join(' ');
}

function foldedHeader(name: string, value: string): string {
  const lines: string[] = [];
  let line = `${name}:`;
  for (const part of value.split(/(, | )/).filter(Boolean)) {
    const candidate = line + (line === `${name}:` ? ' ' : '') + part;
    if (Buffer.byteLength(candidate, 'utf8') > 78 && line !== `${name}:`) {
      lines.push(line);
      line = ` ${part.trimStart()}`;
    } else line = candidate;
  }
  lines.push(line);
  if (lines.some((item) => Buffer.byteLength(item, 'utf8') > 998)) throw new TypeError(`${name} header exceeds the RFC line limit`);
  return lines.join('\r\n');
}

const encodeBody = (value: string) => Buffer.from(value, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').replace(/\r\n$/, '');

// bcc is accepted so that a whole message can be passed in; it is deliberately never written.
export interface MimeInput { from: string; to: string[]; subject: string; text?: string; html?: string; cc?: string[]; bcc?: string[]; replyTo?: string; headers?: Record<string, string>; attachments?: Array<{ filename: string; contentType: string; content: Buffer | null }> }

// Moves the content headers into the first part of a multipart/mixed message and appends one part per file.
function wrapAttachments(headers: string[], body: string, attachments: NonNullable<MimeInput['attachments']>, messageId: string): string {
  const boundary = `postry-mixed-${messageId.replace(/[^a-z0-9]/gi, '').slice(0, 48)}`;
  const content = headers.splice(headers.findIndex((header) => header.startsWith('Content-Type:')));
  headers.push(`Content-Type: multipart/mixed; boundary="${boundary}"`);
  const parts = attachments.map(({ filename, contentType, content: bytes }) => {
    if (!bytes) throw new TypeError('attachment content is unavailable');
    // RFC 2231 form, so that any character is safe.
    const name = encodeURIComponent(filename).replace(/['()*]/g, (char) => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
    return [`Content-Type: ${contentType}`, 'Content-Transfer-Encoding: base64', `Content-Disposition: attachment;\r\n filename*=utf-8''${name}`, '',
      bytes.toString('base64').replace(/.{1,76}/g, '$&\r\n').replace(/\r\n$/, '')].join('\r\n');
  });
  return [[...content, '', body].join('\r\n'), ...parts].map((part) => `--${boundary}\r\n${part}`).join('\r\n') + `\r\n--${boundary}--`;
}

export function createMimeMessage(message: MimeInput, { messageId = randomUUID(), date = new Date(), dkim }: { messageId?: string; date?: Date; dkim?: DkimSigner } = {}): string {
  const from = addressValue(message.from);
  const recipients = message.to.map(addressValue);
  const subjectText = String(message.subject);
  if (/[\r\n\0]/.test(subjectText)) throw new TypeError('MIME header contains a control character');
  const subject = /^[\x20-\x7e]*$/.test(subjectText) && Buffer.byteLength(subjectText, 'utf8') <= 70
    ? subjectText : encodedWords(subjectText);
  if (!recipients.length) throw new TypeError('message needs at least one recipient');
  const headers = [
    foldedHeader('From', from),
    foldedHeader('To', recipients.join(', ')),
    ...(message.cc?.length ? [foldedHeader('Cc', message.cc.map(addressValue).join(', '))] : []),
    ...(message.replyTo ? [foldedHeader('Reply-To', addressValue(message.replyTo))] : []),
    foldedHeader('Subject', subject),
    ...Object.entries(message.headers ?? {}).map(([name, value]) => {
      if (!/^[A-Za-z0-9-]+$/.test(name) || /[\r\n\0]/.test(value)) throw new TypeError('MIME header contains a control character');
      return foldedHeader(name, value);
    }),
    `Date: ${date.toUTCString()}`,
    `Message-ID: <${messageId}@postry.local>`,
    `X-Postry-Message-ID: ${messageId}`,
    'MIME-Version: 1.0',
  ];
  let body;
  if (message.text && message.html) {
    const boundary = `postry-${messageId.replace(/[^a-z0-9]/gi, '').slice(0, 48)}`;
    headers.push(`Content-Type: multipart/alternative; boundary="${boundary}"`);
    body = [
      `--${boundary}`,
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      encodeBody(message.text),
      `--${boundary}`,
      'Content-Type: text/html; charset=utf-8',
      'Content-Transfer-Encoding: base64',
      '',
      encodeBody(message.html),
      `--${boundary}--`,
      '',
    ].join('\r\n');
  } else {
    const contentType = message.html ? 'text/html' : 'text/plain';
    headers.push(`Content-Type: ${contentType}; charset=utf-8`, 'Content-Transfer-Encoding: base64');
    body = encodeBody(message.html || message.text || '');
  }
  if (message.attachments?.length) body = wrapAttachments(headers, body, message.attachments, messageId);
  const raw = `${headers.join('\r\n')}\r\n\r\n${body}\r\n`;
  if (!dkim) return raw;
  return dkim.sign(raw);
}
