// Domain rules shared by both backends. Pure: no storage, no network.
import { createHash } from 'node:crypto';
import { normalizeInstant } from './access.js';
export const MAX_MESSAGE_BYTES = 1024 * 1024;
export const httpError = (message, statusCode = 400) => Object.assign(new Error(message), { statusCode });
export const unauthorized = () => httpError('unauthorized', 401);
export function validateAddress(value, field) {
    if (typeof value !== 'string' || value.length > 320 || !/^[^\s<>@]+@[^\s<>@]+$/.test(value))
        throw httpError(`${field} must be a valid email address`);
    return value;
}
export function assertKnownOptions(options, known, label) {
    const unknown = Object.keys(options).find((key) => !known.includes(key));
    if (unknown !== undefined)
        throw new TypeError(`unknown ${label} option: ${unknown}`);
}
export function validateLimit(limit) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100)
        throw httpError('limit must be an integer from 1 to 100');
}
export function validateIdempotencyKey(key) {
    if (key === undefined || key === null)
        return null;
    if (typeof key !== 'string' || !key || key.length > 200 || /[\r\n]/.test(key))
        throw httpError('idempotencyKey is invalid');
    return key;
}
const isHeader = (value) => typeof value === 'string' && value.length <= 998 && !/[\r\n]/.test(value);
const assertSize = (value, label) => {
    if (Buffer.byteLength(JSON.stringify(value)) > MAX_MESSAGE_BYTES)
        throw httpError(`${label} exceeds 1 MiB`, 413);
};
export function validateMessage(input) {
    if (!input || typeof input !== 'object' || Array.isArray(input))
        throw httpError('message must be an object');
    const from = validateAddress(input.from, 'from');
    const to = input.to;
    if (!Array.isArray(to) || to.length < 1 || to.length > 100)
        throw httpError('to must contain 1 to 100 addresses');
    to.forEach((recipient) => validateAddress(recipient, 'to[]'));
    const { subject } = input;
    if (!isHeader(subject))
        throw httpError('subject is invalid');
    const text = input.text ?? '';
    const html = input.html ?? '';
    if (typeof text !== 'string' || typeof html !== 'string')
        throw httpError('text and html must be strings');
    if (!text && !html)
        throw httpError('text or html is required');
    const message = { from, to, subject, text, html };
    assertSize(message, 'message');
    return message;
}
export const payloadHash = ({ from, to, subject, text, html }) => createHash('sha256').update(JSON.stringify({ from, to, subject, text, html })).digest('hex');
export function validateDraft({ from, to = [], subject = '', text = '', html = '' }) {
    const sender = validateAddress(from, 'from');
    if (!Array.isArray(to) || to.length > 100)
        throw httpError('to must be an array of at most 100 addresses');
    to.forEach((recipient) => validateAddress(recipient, 'to[]'));
    if (!isHeader(subject) || typeof text !== 'string' || typeof html !== 'string')
        throw httpError('draft fields are invalid');
    const draft = { from: sender, to, subject, text, html };
    assertSize(draft, 'draft');
    return draft;
}
export function validateTemplate({ name, subject, text = '', html = '' }) {
    if (typeof name !== 'string' || !name.trim() || name.length > 100 || !isHeader(subject) ||
        typeof text !== 'string' || typeof html !== 'string' || (!text && !html))
        throw httpError('template fields are invalid');
    return { name: name.trim(), subject, text, html };
}
const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export function renderTemplate(template, variables) {
    let renderedBytes = 0;
    const interpolate = (value, escape) => value.replace(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g, (_, path) => {
        const raw = path.split('.').reduce((object, part) => (object != null && Object.hasOwn(Object(object), part) ? object[part] : undefined), variables);
        const text = raw == null ? '' : String(raw);
        const replacement = escape ? text.replace(/[&<>"']/g, (char) => ENTITIES[char]) : text;
        renderedBytes += Buffer.byteLength(replacement);
        if (renderedBytes > MAX_MESSAGE_BYTES)
            throw httpError('rendered template exceeds 1 MiB', 413);
        return replacement;
    });
    const subject = interpolate(template.subject, false);
    if (!isHeader(subject))
        throw httpError('rendered template subject is invalid');
    return { subject, text: interpolate(template.text, false), html: interpolate(template.html, true) };
}
export function assertVariables(variables) {
    if (!variables || typeof variables !== 'object' || Array.isArray(variables))
        throw httpError('variables must be an object');
}
export function groupThreads(messages, limit) {
    const threads = new Map();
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
export function pageCursor(before, beforeId) {
    const time = normalizeInstant(before, 'before');
    if (beforeId === undefined || beforeId === null)
        return { time, id: null };
    if (!time || typeof beforeId !== 'string' || !beforeId || beforeId.length > 200)
        throw httpError('beforeId requires before and must be an id');
    return { time, id: beforeId };
}
