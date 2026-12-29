// The SMTP server adapter shared by both backends: receiving (protocol, limits, sender authentication) and submission.
// Storage is supplied by the backend: findRecipient, countMessage and store.
import { simpleParser } from 'mailparser';
import { SMTPServer } from 'smtp-server';
import { connectionLimiter, failureLimiter } from './access.js';
import { toMessage } from './submission.js';
import { verifyDkim } from './dkim.js';
import { evaluateDmarc, evaluateSpf } from './domain-auth.js';
import { parseDeliveryStatusReport } from './dsn.js';
import { httpError } from './rules.js';
import { scanMessage } from './mailbox-rules.js';
export const MAX_SUBMISSION_BYTES = 15 * 1024 * 1024;
const LOOPBACK_PEERS = ['127.0.0.1', '::1', '::ffff:127.0.0.1'];
const smtpError = (message, responseCode) => Object.assign(new Error(message), { responseCode });
const domainOf = (value) => value.split('@').at(-1)?.toLowerCase() ?? '';
export const safeCode = (error, fallback) => {
    const { code } = error;
    return /^[A-Z0-9_]{1,50}$/.test(code ?? '') ? code : fallback;
};
export const referencesOf = (value) => (Array.isArray(value) ? value : (String(value ?? '').match(/<[^<>]+>/g) ?? []));
export const contentOf = (parsed) => ({ sender: parsed.from?.value[0]?.address ?? null, subject: parsed.subject ?? '', text: parsed.text ?? '', html: typeof parsed.html === 'string' ? parsed.html : '',
    messageId: parsed.messageId ?? null, inReplyTo: parsed.inReplyTo ?? null, references: referencesOf(parsed.references) });
export function assertSmtpOptions({ maxMessageBytes, maxMessagesPerMinutePerIp, key, cert }) {
    if (!Number.isInteger(maxMessageBytes) || maxMessageBytes < 1024 || maxMessageBytes > 10 * 1024 * 1024)
        throw httpError('maxMessageBytes must be from 1024 to 10485760');
    if (!Number.isInteger(maxMessagesPerMinutePerIp) || maxMessagesPerMinutePerIp < 1 || maxMessagesPerMinutePerIp > 10000)
        throw httpError('maxMessagesPerMinutePerIp is invalid');
    if ((key && !cert) || (!key && cert))
        throw httpError('SMTP TLS requires both key and cert');
}
function readData(stream, maxBytes) {
    return new Promise((resolve, reject) => {
        const chunks = [];
        let size = 0;
        stream.on('data', (chunk) => {
            size += chunk.length;
            if (size > maxBytes)
                chunks.length = 0;
            else
                chunks.push(chunk);
        });
        stream.once('error', () => reject(smtpError('message stream failed', 451)));
        stream.once('end', () => (size > maxBytes || stream.sizeExceeded ? reject(smtpError('message too large', 552)) : resolve(Buffer.concat(chunks))));
    });
}
async function authenticate({ raw, parsed, session, domainAuth }) {
    const results = { spf: session.postrySpf ?? { result: 'none' }, dkim: [], dmarc: { result: 'none', policy: 'none' } };
    if (!domainAuth.verifyDmarc)
        return results;
    const boundary = raw.indexOf(Buffer.from('\r\n\r\n'));
    const headers = raw.subarray(0, boundary < 0 ? raw.length : boundary).toString('latin1');
    const from = parsed.from?.value;
    const mailbox = from?.length === 1 ? from[0]?.address : undefined;
    if ((headers.match(/^from\s*:/gim) ?? []).length !== 1 || typeof mailbox !== 'string' || !/^[^\s<>@]+@[^\s<>@]+$/.test(mailbox)) {
        throw smtpError('message must contain exactly one From mailbox for DMARC', 550);
    }
    results.dkim = [await verifyDkim(raw, { resolveTxt: domainAuth.resolver?.resolveTxt })];
    results.dmarc = await evaluateDmarc({ fromDomain: domainOf(mailbox), envelopeDomain: domainOf(session.envelope.mailFrom ? session.envelope.mailFrom.address : ''),
        spfResult: results.spf, dkimResults: results.dkim, resolver: domainAuth.resolver, organizationalDomain: domainAuth.organizationalDomain });
    if (results.dmarc.policy === 'reject' && results.dmarc.result !== 'pass')
        throw smtpError('message rejected by DMARC policy', 550);
    return results;
}
async function receive(stream, session, { maxMessageBytes, maxMessagesPerMinutePerIp, domainAuth, scanner, countMessage, store }) {
    const data = readData(stream, maxMessageBytes);
    data.catch(() => { });
    let count;
    try {
        count = await countMessage(session.remoteAddress ?? 'unknown');
    }
    catch {
        stream.resume();
        throw smtpError('rate limit storage unavailable', 451);
    }
    if (count > maxMessagesPerMinutePerIp) {
        stream.resume();
        throw smtpError('source message rate exceeded', 421);
    }
    const raw = await data;
    const parsed = await simpleParser(raw).catch(() => { throw smtpError('message parsing failed', 554); });
    const authResults = await authenticate({ raw, parsed, session, domainAuth });
    const sender = session.envelope.mailFrom ? session.envelope.mailFrom.address : null;
    await store({
        raw, authResults, envelopeFrom: sender, scan: await scanMessage(scanner, raw),
        status: authResults.dmarc.policy === 'quarantine' && authResults.dmarc.result !== 'pass' ? 'quarantined' : 'accepted',
        recipients: [...new Set(session.envelope.rcptTo.map((item) => item.address.toLowerCase()))],
        content: contentOf(parsed),
        // Delivery reports arrive with the null sender.
        report: sender ? null : parseDeliveryStatusReport(raw.toString('utf8')),
    });
}
function listenOn(smtp, { host, port, listeners, onError }) {
    smtp.on('error', (error) => {
        try {
            onError({ code: safeCode(error, 'smtp_server_error') });
        }
        catch { /* observers must not crash the listener */ }
    });
    return new Promise((resolveListen, reject) => {
        smtp.once('error', reject);
        smtp.listen(port, host, () => {
            smtp.removeListener('error', reject);
            let closed = false;
            const close = () => new Promise((resolveClose, rejectClose) => {
                if (closed)
                    return resolveClose();
                closed = true;
                smtp.close((error) => {
                    listeners.delete(close);
                    if (error)
                        rejectClose(error);
                    else
                        resolveClose();
                });
            });
            listeners.add(close);
            resolveListen({ host, port: smtp.server.address().port, close });
        });
    });
}
export async function startInboundSmtp({ host, port, key, cert, requireTls = false, maxMessageBytes, maxMessagesPerMinutePerIp, maxConnectionsPerIp, domainAuth = {}, scanner, allowRemote = false, onError = () => { }, findRecipient, countMessage, store, listeners }) {
    const connections = connectionLimiter(maxConnectionsPerIp);
    const smtp = new SMTPServer({
        name: 'localhost',
        ...(key && cert ? { key, cert } : {}),
        secure: false,
        authOptional: true,
        disabledCommands: ['AUTH'],
        hideSTARTTLS: !key || !cert,
        size: maxMessageBytes,
        maxClients: 100,
        maxRecipients: 100,
        disableReverseLookup: true,
        logger: false,
        onConnect: (session, callback) => {
            if (!allowRemote && !LOOPBACK_PEERS.includes(session.remoteAddress))
                return callback(smtpError('local receiver only', 554));
            if (!connections.admit(session))
                return callback(smtpError('too many connections from this address', 421));
            callback();
        },
        onClose: (session) => connections.release(session),
        onMailFrom: (address, session, callback) => {
            if (requireTls && !session.secure)
                return callback(smtpError('TLS is required', 530));
            if (!domainAuth.verifySpf)
                return callback();
            void evaluateSpf({ ip: session.remoteAddress, mailFrom: address.address, helo: session.hostNameAppearsAs, resolver: domainAuth.resolver })
                .then((result) => { session.postrySpf = result; callback(); })
                .catch(() => { session.postrySpf = { result: 'temperror', domain: domainOf(address.address) }; callback(); });
        },
        onRcptTo: (recipient, _session, callback) => {
            void (async () => findRecipient(recipient.address.toLowerCase()))()
                .then((matches) => callback(matches === 1 ? undefined : smtpError('recipient not accepted', 550)))
                .catch(() => callback(smtpError('temporary storage error', 451)));
        },
        onData: (stream, session, callback) => {
            receive(stream, session, { maxMessageBytes, maxMessagesPerMinutePerIp, domainAuth, scanner, countMessage, store })
                .then(() => callback(null, 'Message stored locally'))
                .catch((error) => callback(error.responseCode ? error : smtpError('temporary storage error', 451)));
        },
    });
    return listenOn(smtp, { host, port, listeners, onError });
}
export async function startSubmission({ host = '127.0.0.1', port = 0, key, cert, implicitTls = false, maxConnectionsPerIp = 10, maxAuthFailuresPerMinute = 10, allowRemote, listeners, authorize, send, onError = () => { } }) {
    if (!['127.0.0.1', '::1', 'localhost'].includes(host) && !allowRemote)
        throw new Error('public submission listener requires allowPublicSmtp: true');
    if (!key || !cert)
        throw new Error('submission requires a TLS key and cert: passwords never travel in clear text');
    const connections = connectionLimiter(maxConnectionsPerIp);
    const failures = failureLimiter(maxAuthFailuresPerMinute);
    const smtp = new SMTPServer({
        name: 'localhost', key, cert, secure: implicitTls, authMethods: ['PLAIN', 'LOGIN'], allowInsecureAuth: false, authOptional: false,
        size: MAX_SUBMISSION_BYTES, maxClients: 100, maxRecipients: 100, disableReverseLookup: true, logger: false,
        onConnect: (session, callback) => callback(connections.admit(session) ? undefined : smtpError('too many connections from this address', 421)),
        onClose: (session) => connections.release(session),
        // The password is an API key or a user token. The user name is not used: the secret alone says who is calling.
        onAuth: (auth, session, callback) => {
            const ip = session.remoteAddress ?? 'unknown';
            if (failures.blocked(ip))
                return callback(smtpError('too many failed sign-ins from this address', 421));
            void (async () => authorize(auth.password ?? '', ip))().catch(() => false).then((allowed) => {
                if (!allowed) {
                    failures.record(ip);
                    return callback(smtpError('authentication failed', 535));
                }
                callback(null, { user: auth.password });
            });
        },
        onData: (stream, session, callback) => {
            const chunks = [];
            let size = 0;
            stream.on('data', (chunk) => { size += chunk.length; if (size <= MAX_SUBMISSION_BYTES)
                chunks.push(chunk); });
            stream.once('error', () => callback(smtpError('message stream failed', 451)));
            stream.once('end', () => {
                if (size > MAX_SUBMISSION_BYTES || stream.sizeExceeded)
                    return callback(smtpError('message too large', 552));
                const { mailFrom, rcptTo } = session.envelope;
                void (async () => {
                    const parsed = await simpleParser(Buffer.concat(chunks)).catch(() => { throw smtpError('message parsing failed', 554); });
                    const message = toMessage(parsed, mailFrom ? mailFrom.address : '', rcptTo.map((item) => item.address));
                    return send({ ...message, apiKey: session.user });
                })().then((result) => callback(null, `Queued as ${result.id}`)).catch((error) => {
                    if (error.responseCode)
                        return callback(error);
                    const status = error.statusCode ?? 500;
                    // Refusals are final and explained; anything unexpected asks the client to try again, saying nothing.
                    if (status >= 500)
                        return callback(smtpError('temporary failure, try again later', 451));
                    callback(smtpError(error.message, status === 429 ? 452 : status === 413 ? 552 : 554));
                });
            });
        },
    });
    return listenOn(smtp, { host, port, listeners, onError });
}
