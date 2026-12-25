import { randomUUID } from 'node:crypto';

const headerValue = (value) => {
  const text = String(value);
  if (/[\r\n\0]/.test(text)) throw new TypeError('MIME header contains a control character');
  return /^[\x20-\x7e]*$/.test(text) ? text : `=?UTF-8?B?${Buffer.from(text, 'utf8').toString('base64')}?=`;
};

const encodeBody = (value) => Buffer.from(value, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').replace(/\r\n$/, '');

export function createMimeMessage(message, { messageId = randomUUID(), date = new Date(), dkim } = {}) {
  const from = headerValue(message.from);
  const recipients = message.to.map(headerValue);
  const subject = headerValue(message.subject);
  if (!recipients.length) throw new TypeError('message needs at least one recipient');
  const headers = [
    `From: ${from}`,
    `To: ${recipients.join(', ')}`,
    `Subject: ${subject}`,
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
    body = encodeBody(message.html || message.text);
  }
  const raw = `${headers.join('\r\n')}\r\n\r\n${body}\r\n`;
  if (!dkim) return raw;
  return dkim.sign(raw);
}
