// Delivery logic shared by the SQLite and PostgreSQL backends; each backend only persists the outcome.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { enforcedMx, mxAllowed } from './mta-sts.js';
import { createMimeMessage } from './mime.js';
import { sendDirectSmtp, sendSmtp } from './smtp-transport.js';
function mxPolicy(transport, cache) {
    if (transport.mtaSts === false)
        return undefined;
    const options = { ...transport.mtaSts, timeoutMs: transport.timeoutMs, allowPrivate: transport.allowPrivateMx, ca: transport.ca };
    return async (domain) => {
        const patterns = await enforcedMx(domain, cache, options);
        return patterns && ((exchange) => mxAllowed(patterns, exchange));
    };
}
// Sent as Message-ID and ENVID; a delivery report is only believed if it returns it intact.
export const messageReference = (secret, messageId) => `${messageId}.${createHmac('sha256', secret).update(messageId).digest('hex').slice(0, 32)}`;
export function matchesReference(secret, report) {
    const expected = Buffer.from(messageReference(secret, report.messageId));
    const supplied = Buffer.from(`${report.messageId}.${report.token ?? ''}`);
    return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}
export const DEFAULT_MAX_ATTEMPTS = 100;
export const DEFAULT_RETRY_WINDOW_MS = 72 * 60 * 60 * 1000;
export function deliveryRetryDelay(transport, attempts) {
    if (transport.retryDelayMs === 0)
        return 0;
    const base = transport.retryDelayMs ?? 30_000;
    const delay = Math.min(6 * 60 * 60 * 1000, base * (2 ** Math.min(Math.max(0, attempts - 1), 20)));
    return Math.round(delay * (0.8 + Math.random() * 0.4));
}
// The window is checked only after an attempt, so mail queued during an outage still gets one.
export const retriesExhausted = ({ attempts, createdAt, maxAttempts, retryWindowMs }) => attempts >= maxAttempts || Date.now() - new Date(createdAt).getTime() >= retryWindowMs;
export function validateResolution(action) {
    if (!['accepted', 'bounced', 'retry'].includes(action))
        throw Object.assign(new Error('action must be accepted, bounced or retry'), { statusCode: 400 });
    return action === 'retry' ? 'queued' : action;
}
// Message status once no recipient is waiting for another attempt.
export function finalStatus({ accepted, bounced, uncertain }) {
    if (uncertain)
        return 'delivery_uncertain';
    if (bounced)
        return accepted ? 'partial_bounce' : 'bounced';
    return 'accepted_by_smtp';
}
export const DSN_OUTCOMES = {
    failed: { event: 'delivery.bounced', recipient: 'bounced' },
    delayed: { event: 'delivery.delayed', recipient: null },
    delivered: { event: 'delivery.confirmed_by_dsn', recipient: 'delivered_to_remote' },
};
export function recipientCounts(rows) {
    const by = Object.fromEntries(rows.map((row) => [row.status, Number(row.count)]));
    return { queued: by.queued ?? 0, accepted: (by.accepted ?? 0) + (by.delivered_to_remote ?? 0), bounced: by.bounced ?? 0,
        uncertain: by.delivery_uncertain ?? 0, sending: by.sending ?? 0 };
}
// Message status after a delivery report changed one recipient; null keeps the current one.
export function statusAfterReport(action, rows) {
    if (action === 'failed')
        return recipientCounts(rows).accepted ? 'partial_bounce' : 'bounced';
    if (action === 'delivered' && rows.every((row) => ['delivered_to_remote', 'bounced'].includes(row.status)))
        return 'delivered_to_remote';
    return null;
}
// A refusal after DATA is about the content, so only the RCPT ones count against the address.
function addressRefused(error, recipient) {
    const atRcpt = error.atRcpt ?? (error.code === 'SMTP_RECIPIENT_REJECTED' ? error.rejected : undefined);
    return atRcpt?.some((item) => item.recipient === recipient) ?? false;
}
function encode({ transport, provider, message, reference }) {
    // A provider signs with its own keys.
    try {
        return { raw: createMimeMessage(message, { messageId: reference, dkim: provider ? undefined : transport.dkim }) };
    }
    catch (error) {
        return { failure: error.code ?? 'MIME_ENCODING_FAILED' };
    }
}
const unsendable = (recipients, errorCode) => ({ accepted: [], rejected: recipients.map((recipient) => ({ recipient, code: 550, permanent: true })), uncertain: [], hardBounces: [], errorCode });
// One request for all recipients, so they share its outcome. A refusal here says nothing about an address.
async function deliverThroughProvider(provider, raw, { recipients, markSending, markAccepted }) {
    const result = await provider(raw, () => markSending(recipients));
    const outcome = { accepted: [], rejected: [], uncertain: [], hardBounces: [], errorCode: result.reason ?? null, retryAfterMs: result.retryAfterMs };
    for (const recipient of recipients) {
        if (result.kind === 'accepted') {
            await markAccepted(recipient);
            outcome.accepted.push(recipient);
        }
        else if (result.kind === 'uncertain')
            outcome.uncertain.push(recipient);
        else
            outcome.rejected.push({ recipient, code: result.kind === 'rejected' ? 550 : 451, permanent: result.kind === 'rejected' });
    }
    return outcome;
}
// markSending runs just before the bytes leave; markAccepted as soon as a peer confirms.
export async function attemptDelivery({ transport, provider, message, messageId, reference, recipients, markSending, markAccepted, policies }) {
    const accepted = [];
    const rejected = [];
    const uncertain = [];
    let errorCode = null;
    const hardBounces = [];
    const reject = (recipient, code, permanent) => rejected.push({ recipient, code: code ?? (permanent ? 550 : 451), permanent });
    // Only an answer to RCPT TO speaks about the address. shortcut: a few servers answer 550 for policy reasons; an operator can remove the entry.
    const refused = (recipient, code, aboutAddress = true) => {
        if (aboutAddress && [550, 551, 553].includes(code))
            hardBounces.push(recipient);
        reject(recipient, code, code >= 500);
    };
    const encoded = encode({ transport, provider, message, reference });
    if ('failure' in encoded)
        return unsendable(recipients, encoded.failure);
    const { raw } = encoded;
    if (provider)
        return deliverThroughProvider(provider, raw, { recipients, markSending, markAccepted });
    const groups = transport.direct ? recipients.map((recipient) => [recipient]) : [recipients];
    for (const group of groups) {
        if (!group.length)
            continue;
        let transmitting = [];
        const options = { ...transport, sender: message.from, message: raw, envelopeId: reference ?? messageId,
            beforeData: async (list) => { await markSending(list); transmitting = list; } };
        try {
            const result = transport.direct
                ? await sendDirectSmtp({ ...options, recipient: group[0], mxPolicy: mxPolicy(transport, policies) })
                : await sendSmtp({ ...options, recipients: group });
            for (const recipient of result.accepted) {
                await markAccepted(recipient);
                accepted.push(recipient);
            }
            for (const item of result.rejected)
                refused(item.recipient, item.code);
        }
        catch (thrown) {
            const error = thrown;
            errorCode ??= error.code ?? 'SMTP_DELIVERY_FAILURE';
            for (const recipient of group) {
                if (error.deliveryUncertain && transmitting.includes(recipient)) {
                    uncertain.push(recipient);
                    continue;
                }
                const known = error.rejected?.find((item) => item.recipient === recipient);
                if (known)
                    refused(recipient, known.code, addressRefused(error, recipient));
                else
                    reject(recipient, error.responseCode, !error.deliveryUncertain && error.retryable === false);
            }
        }
    }
    return { accepted, rejected, uncertain, errorCode, hardBounces };
}
