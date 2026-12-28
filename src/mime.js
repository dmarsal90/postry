import { randomUUID } from 'node:crypto';
function addressValue(value) {
    const text = String(value);
    if (/[\r\n\0<>]/.test(text) || !/^[^\s@]+@[^\s@]+$/.test(text))
        throw new TypeError('MIME address is invalid');
    return text;
}
function encodedWords(value) {
    const words = [];
    let chunk = '';
    for (const character of value) {
        if (Buffer.byteLength(chunk + character) > 42 && chunk) {
            words.push(`=?UTF-8?B?${Buffer.from(chunk).toString('base64')}?=`);
            chunk = '';
        }
        chunk += character;
    }
    if (chunk)
        words.push(`=?UTF-8?B?${Buffer.from(chunk).toString('base64')}?=`);
    return words.join(' ');
}
function foldedHeader(name, value) {
    const lines = [];
    let line = `${name}:`;
    for (const part of value.split(/(, | )/).filter(Boolean)) {
        const candidate = line + (line.endsWith(':') ? ' ' : '') + part;
        if (Buffer.byteLength(candidate, 'utf8') > 78 && line !== `${name}:`) {
            lines.push(line);
            line = ` ${part.trimStart()}`;
        }
        else
            line = candidate;
    }
    lines.push(line);
    if (lines.some((item) => Buffer.byteLength(item, 'utf8') > 998))
        throw new TypeError(`${name} header exceeds the RFC line limit`);
    return lines.join('\r\n');
}
const encodeBody = (value) => Buffer.from(value, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').replace(/\r\n$/, '');
export function createMimeMessage(message, { messageId = randomUUID(), date = new Date(), dkim } = {}) {
    const from = addressValue(message.from);
    const recipients = message.to.map(addressValue);
    const subjectText = String(message.subject);
    if (/[\r\n\0]/.test(subjectText))
        throw new TypeError('MIME header contains a control character');
    const subject = /^[\x20-\x7e]*$/.test(subjectText) && Buffer.byteLength(subjectText, 'utf8') <= 70
        ? subjectText : encodedWords(subjectText);
    if (!recipients.length)
        throw new TypeError('message needs at least one recipient');
    const headers = [
        foldedHeader('From', from),
        foldedHeader('To', recipients.join(', ')),
        ...(message.cc?.length ? [foldedHeader('Cc', message.cc.map(addressValue).join(', '))] : []),
        ...(message.replyTo ? [foldedHeader('Reply-To', addressValue(message.replyTo))] : []),
        foldedHeader('Subject', subject),
        ...Object.entries(message.headers ?? {}).map(([name, value]) => {
            if (!/^[A-Za-z0-9-]+$/.test(name) || /[\r\n\0]/.test(value))
                throw new TypeError('MIME header contains a control character');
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
    }
    else {
        const contentType = message.html ? 'text/html' : 'text/plain';
        headers.push(`Content-Type: ${contentType}; charset=utf-8`, 'Content-Transfer-Encoding: base64');
        body = encodeBody(message.html || message.text || '');
    }
    const raw = `${headers.join('\r\n')}\r\n\r\n${body}\r\n`;
    if (!dkim)
        return raw;
    return dkim.sign(raw);
}
