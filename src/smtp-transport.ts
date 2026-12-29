import { connect as connectNet, isIP, BlockList, type Socket } from 'node:net';
import { connect as connectTls, type TLSSocket } from 'node:tls';
import { resolveMx, lookup } from 'node:dns/promises';
import { domainToASCII } from 'node:url';
import type { SmtpAuth, SmtpTransport } from '../types/common.js';

export interface RejectedRecipient { recipient: string; code: number }
export interface SmtpError extends Error {
  code?: string; responseCode?: number; retryable?: boolean; deliveryUncertain?: boolean; rejected?: RejectedRecipient[]; atRcpt?: RejectedRecipient[];
}
export interface Envelope { accepted: string[]; rejected: RejectedRecipient[] }
interface Deadlines { timeoutMs: number; sessionTimeoutMs: number }
interface TlsSettings { host: string; timeoutMs: number; rejectUnauthorized?: boolean; servername?: string; ca?: string | Buffer }
interface SessionSettings extends TlsSettings { secure: string | false; helo: string; auth?: SmtpAuth }
interface Session { socket: Socket; channel: SmtpChannel }
type Waiter = { resolve(lines: string[]): void; reject(error: Error): void };

export interface SmtpSendOptions extends Omit<SmtpTransport, 'host' | 'secure'> {
  host?: string;
  secure?: string | false;
  sender: string;
  recipients: string[];
  message: string;
  envelopeId?: string;
  beforeData?: (accepted: string[]) => unknown;
}
export interface DirectSmtpOptions extends Omit<SmtpSendOptions, 'recipients'> {
  recipient: string;
  mxResolver?: (domain: string) => Promise<Array<{ exchange: string; priority: number }>>;
  // Which exchanges the recipient domain allows (MTA-STS), or null when it restricts nothing.
  mxPolicy?: (domain: string) => Promise<((exchange: string) => boolean) | null>;
}

function smtpError(response: string): SmtpError {
  const responseCode = Number(response.slice(0, 3));
  // 530/534/535/538 are authentication configuration errors: keep the mail queued.
  const retryable = (responseCode >= 400 && responseCode < 500) || [530, 534, 535, 538].includes(responseCode);
  return Object.assign(new Error('SMTP peer rejected a command'), { responseCode, retryable, code: retryable ? 'SMTP_TEMPORARY_REJECTION' : 'SMTP_PERMANENT_REJECTION' });
}

class SmtpChannel {
  socket: Socket;
  buffer: string;
  lines: string[];
  pending: Waiter[];
  failed: Error | null;
  maxLineBytes: number;
  maxResponseBytes: number;
  responseBytes: number;
  onData: (chunk: Buffer) => void;
  onError: (error: Error) => void;

  constructor(socket: Socket, { maxLineBytes = 8192, maxResponseBytes = 65536 } = {}) {
    this.socket = socket;
    this.buffer = '';
    this.lines = [];
    this.pending = [];
    this.failed = null;
    this.maxLineBytes = maxLineBytes;
    this.maxResponseBytes = maxResponseBytes;
    this.responseBytes = 0;
    this.onData = (chunk) => {
      this.buffer += chunk.toString('utf8');
      if (Buffer.byteLength(this.buffer, 'utf8') > this.maxLineBytes && !this.buffer.includes('\n')) {
        this.onError(Object.assign(new Error('SMTP response line exceeds limit'), { code: 'SMTP_RESPONSE_TOO_LARGE', retryable: true }));
        socket.destroy();
        return;
      }
      let end;
      while ((end = this.buffer.indexOf('\n')) >= 0) {
        const line = this.buffer.slice(0, end).replace(/\r$/, '');
        this.buffer = this.buffer.slice(end + 1);
        this.responseBytes += Buffer.byteLength(line, 'utf8') + 2;
        if (Buffer.byteLength(line, 'utf8') > this.maxLineBytes || this.responseBytes > this.maxResponseBytes) {
          this.onError(Object.assign(new Error('SMTP response exceeds limit'), { code: 'SMTP_RESPONSE_TOO_LARGE', retryable: true }));
          socket.destroy();
          return;
        }
        this.lines.push(line);
        if (/^\d{3} /.test(line)) {
          const waiter = this.pending.shift();
          if (waiter) waiter.resolve(this.lines.splice(0));
          this.responseBytes = 0;
        }
      }
    };
    this.onError = (error) => {
      this.failed = error;
      for (const waiter of this.pending.splice(0)) waiter.reject(error);
    };
    socket.on('data', this.onData);
    socket.on('error', this.onError);
    socket.on('close', () => this.onError(Object.assign(new Error('SMTP connection closed'), { code: 'SMTP_CONNECTION_CLOSED' })));
  }

  write(data: string): Promise<void> {
    if (this.failed) return Promise.reject(this.failed);
    return new Promise<void>((resolve, reject) => this.socket.write(data, (error) => error ? reject(error) : resolve()));
  }

  async command(line: string): Promise<string[]> {
    const response = this.response();
    response.catch(() => {}); // a failed write must not leave this rejection unhandled
    await this.write(`${line}\r\n`);
    return response;
  }

  response(): Promise<string[]> {
    if (this.failed) return Promise.reject(this.failed);
    return new Promise((resolve, reject) => this.pending.push({ resolve, reject }));
  }

  stop() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('error', this.onError);
  }
}

function expect(lines: string[], accepted: number[]): string[] {
  const response = lines.at(-1) ?? '';
  if (!accepted.includes(Number(response.slice(0, 3)))) throw smtpError(response);
  return lines;
}

// SNI must be a host name, never an address literal.
const defaultServername = (host: string) => (isIP(host) ? undefined : host);

async function connectSocket(options: TlsSettings & { port: number }, useTls: boolean): Promise<Socket> {
  const { host, port, timeoutMs, rejectUnauthorized, servername, ca } = options;
  const socket = useTls
    ? connectTls({ host, port, timeout: timeoutMs, rejectUnauthorized, servername: servername ?? defaultServername(host), ca })
    : connectNet({ host, port, timeout: timeoutMs });
  socket.setTimeout(timeoutMs, () => socket.destroy(Object.assign(new Error('SMTP connection timed out'), { code: 'ETIMEDOUT', retryable: true })));
  await new Promise<void>((resolve, reject) => {
    const event = useTls ? 'secureConnect' : 'connect';
    const onError = (error: Error) => { socket.removeListener(event, onReady); reject(error); };
    const onReady = () => { socket.removeListener('error', onError); resolve(); };
    socket.once('error', onError);
    socket.once(event, onReady);
  });
  return socket;
}

function dotStuff(message: string): string {
  // Bare CR or LF becomes CRLF so that no peer can see a different end of data.
  let normalized = message.replace(/\r\n|\r|\n/g, '\r\n');
  while (normalized.endsWith('\r\n\r\n')) normalized = normalized.slice(0, -2);
  if (!normalized.endsWith('\r\n')) normalized += '\r\n';
  return `${normalized.replace(/(^|\r\n)\./g, '$1..')}.\r\n`;
}

function encodeXtext(value: string): string {
  return [...Buffer.from(value, 'utf8')].map((byte) => byte < 33 || byte > 126 || byte === 43 || byte === 61
    ? `+${byte.toString(16).toUpperCase().padStart(2, '0')}` : String.fromCharCode(byte)).join('');
}

// Special-purpose ranges (IANA registries). BlockList also applies the IPv4 rules to IPv4-mapped IPv6.
const nonPublic = new BlockList();
const specialIpv4: Array<[string, number]> = [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]];
for (const [network, prefix] of specialIpv4) nonPublic.addSubnet(network, prefix, 'ipv4');
const specialIpv6: Array<[string, number]> = [['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 32], ['2002::', 16],
  ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]];
for (const [network, prefix] of specialIpv6) nonPublic.addSubnet(network, prefix, 'ipv6');
export const blockedAddress = (address: string) => nonPublic.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');
const privateMxError = () => Object.assign(new Error('private or non-public MX address is blocked'), { code: 'SMTP_PRIVATE_MX_BLOCKED', retryable: false });
const nonAscii = /[^\x00-\x7f]/;

const unsafePath = (value: unknown) => typeof value !== 'string' || /[\r\n<>]/.test(value);

function assertEnvelope(sender: unknown, recipients: unknown): void {
  if (unsafePath(sender) || !Array.isArray(recipients) || !recipients.length || recipients.some(unsafePath)) throw new TypeError('SMTP envelope is invalid');
}

function assertDeadlines(timeoutMs: number, sessionTimeoutMs: number): void {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) throw new TypeError('SMTP timeoutMs is invalid');
  if (!Number.isInteger(sessionTimeoutMs) || sessionTimeoutMs < timeoutMs || sessionTimeoutMs > 1_200_000) throw new TypeError('SMTP sessionTimeoutMs is invalid');
}

function assertSmtpArguments({ host, port, sender, recipients, message, secure, auth, timeoutMs, helo, sessionTimeoutMs }: SmtpSendOptions & Deadlines & { port: number; helo: string; secure: string | false }): void {
  assertDeadlines(timeoutMs, sessionTimeoutMs);
  if (typeof host !== 'string' || !host || /[\r\n]/.test(host)) throw new TypeError('SMTP host is invalid');
  if (typeof helo !== 'string' || !/^[a-z0-9.-]+$/i.test(helo)) throw new TypeError('SMTP EHLO name is invalid');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('SMTP port is invalid');
  if (!['starttls', 'required-starttls', 'tls'].includes(secure as string)) throw new TypeError('SMTP secure must be starttls, required-starttls or tls');
  assertEnvelope(sender, recipients);
  if (typeof message !== 'string' || !message || /\0/.test(message)) throw new TypeError('SMTP message must be non-empty text');
  const credential = auth && (auth.accessToken ?? auth.password);
  if (auth && (typeof auth.username !== 'string' || typeof credential !== 'string' || !auth.username || !credential)) throw new TypeError('SMTP auth is invalid');
}

const offers = (capabilities: string[], pattern: RegExp) => capabilities.some((line) => pattern.test(line));
const smtpFailure = (message: string, code: string, details: Partial<SmtpError> = {}): SmtpError => Object.assign(new Error(message), { code, ...details });

function upgradeToTls(socket: Socket, { host, timeoutMs, rejectUnauthorized, servername, ca }: TlsSettings): Promise<TLSSocket> {
  return new Promise<TLSSocket>((resolve, reject) => {
    const tlsSocket = connectTls({ socket, timeout: timeoutMs, rejectUnauthorized, servername: servername ?? defaultServername(host), ca });
    tlsSocket.once('secureConnect', () => resolve(tlsSocket));
    tlsSocket.once('error', reject);
  });
}

// Greeting, EHLO, STARTTLS and AUTH. `session` keeps the live socket so the caller can always close it.
async function openSession(session: Session, { secure, helo, auth, ...tls }: SessionSettings): Promise<string[]> {
  expect(await session.channel.response(), [220]);
  let capabilities = expect(await session.channel.command(`EHLO ${helo}`), [250]);
  const hasStartTls = offers(capabilities, /\bSTARTTLS\b/i);
  if (secure === 'required-starttls' && !hasStartTls) throw smtpFailure('SMTP peer does not offer STARTTLS', 'SMTP_STARTTLS_REQUIRED');
  if (secure !== 'tls' && hasStartTls) {
    expect(await session.channel.command('STARTTLS'), [220]);
    session.channel.stop();
    session.socket = await upgradeToTls(session.socket, tls);
    session.channel = new SmtpChannel(session.socket);
    capabilities = expect(await session.channel.command(`EHLO ${helo}`), [250]);
  }
  if (auth) await authenticate(session, capabilities, auth);
  return capabilities;
}

async function authenticate({ socket, channel }: Session, capabilities: string[], auth: SmtpAuth): Promise<void> {
  if ((socket as Partial<TLSSocket>).encrypted !== true) throw smtpFailure('SMTP authentication requires TLS', 'SMTP_AUTH_REQUIRES_TLS');
  if (auth.accessToken) return authenticateWithToken(channel, capabilities, auth.username, auth.accessToken);
  if (!offers(capabilities, /\bAUTH(?:\s|=).*PLAIN/i)) throw smtpFailure('SMTP peer does not offer AUTH PLAIN', 'SMTP_AUTH_UNAVAILABLE');
  const token = Buffer.from(`\0${auth.username}\0${auth.password}`).toString('base64');
  expect(await channel.command(`AUTH PLAIN ${token}`), [235]);
}

async function authenticateWithToken(channel: SmtpChannel, capabilities: string[], username: string, accessToken: string): Promise<void> {
  if (!offers(capabilities, /\bAUTH(?:\s|=).*XOAUTH2/i)) throw smtpFailure('SMTP peer does not offer AUTH XOAUTH2', 'SMTP_AUTH_UNAVAILABLE');
  const response = Buffer.from(`user=${username}\x01auth=Bearer ${accessToken}\x01\x01`).toString('base64');
  const reply = expect(await channel.command(`AUTH XOAUTH2 ${response}`), [235, 334]);
  // A 334 carries the reason for a refusal; an empty line asks for the final answer.
  if (reply.at(-1)!.startsWith('334')) expect(await channel.command(''), [235]);
}

function assertUtf8Support(capabilities: string[], utf8: boolean): void {
  if (utf8 && !offers(capabilities, /\bSMTPUTF8\b/i)) throw smtpFailure('SMTP peer does not support SMTPUTF8', 'SMTPUTF8_UNAVAILABLE', { retryable: false });
}

async function sendEnvelope(channel: SmtpChannel, { capabilities, sender, recipients, envelopeId, utf8 }: { capabilities: string[]; sender: string; recipients: string[]; envelopeId?: string; utf8: boolean }): Promise<Envelope> {
  const supportsDsn = offers(capabilities, /\bDSN\b/i);
  const mailParams = supportsDsn && envelopeId ? ` RET=HDRS ENVID=${encodeXtext(String(envelopeId))}` : '';
  expect(await channel.command(`MAIL FROM:<${sender}>${mailParams}${utf8 ? ' SMTPUTF8' : ''}`), [250]);
  const accepted: string[] = [];
  const rejected: RejectedRecipient[] = [];
  for (const recipient of recipients) {
    const rcptParams = supportsDsn ? ` NOTIFY=FAILURE,DELAY${nonAscii.test(recipient) ? '' : ` ORCPT=rfc822;${encodeXtext(String(recipient))}`}` : '';
    try { expect(await channel.command(`RCPT TO:<${recipient}>${rcptParams}`), [250, 251]); accepted.push(recipient); }
    catch (error) { rejected.push({ recipient, code: (error as SmtpError).responseCode ?? 451 }); }
  }
  if (!accepted.length) throw smtpFailure('SMTP peer rejected every recipient', 'SMTP_RECIPIENT_REJECTED', { retryable: rejected.some((item) => item.code < 500), rejected });
  return { accepted, rejected };
}

async function sendData(channel: SmtpChannel, message: string, { accepted, rejected }: Envelope): Promise<void> {
  try {
    const dataResponse = channel.response();
    dataResponse.catch(() => {});
    await channel.write(dotStuff(message));
    expect(await dataResponse, [250]);
  } catch (thrown) {
    const error = thrown as SmtpError;
    const code = error.responseCode ?? 0;
    if (code >= 400 && code < 600) {
      error.rejected = [...rejected, ...accepted.map((recipient) => ({ recipient, code }))];
      error.atRcpt = rejected;
    } else {
      // No definitive reply: the peer may or may not have the message.
      Object.assign(error, { code: 'SMTP_DELIVERY_UNCERTAIN', deliveryUncertain: true, retryable: false });
    }
    throw error;
  }
}

export async function sendSmtp({
  host,
  port = 25,
  sender,
  recipients,
  message,
  secure = 'starttls',
  auth,
  timeoutMs = 10_000,
  rejectUnauthorized = true,
  servername,
  ca,
  helo = 'postry.local',
  envelopeId,
  sessionTimeoutMs = timeoutMs * 10,
  beforeData,
}: SmtpSendOptions): Promise<Envelope> {
  assertSmtpArguments({ host, port, sender, recipients, message, secure, auth, timeoutMs, helo, sessionTimeoutMs });
  const peer = host as string; // checked above

  const socket = await connectSocket({ host: peer, port, timeoutMs, rejectUnauthorized, servername, ca }, secure === 'tls');
  const session = { socket, channel: new SmtpChannel(socket) };
  const absoluteDeadline = setTimeout(() => session.socket.destroy(Object.assign(new Error('SMTP transaction deadline exceeded'), { code: 'ETIMEDOUT', retryable: true })), sessionTimeoutMs);
  let inSetup = true;
  try {
    const capabilities = await openSession(session, { secure, helo, auth, host: peer, timeoutMs, rejectUnauthorized, servername, ca });
    const utf8 = [sender, ...recipients].some((address) => nonAscii.test(address));
    assertUtf8Support(capabilities, utf8);
    inSetup = false;
    const envelope = await sendEnvelope(session.channel, { capabilities, sender, recipients, envelopeId, utf8 });
    expect(await session.channel.command('DATA'), [354]);
    // Lets the caller record that the message is about to leave; a failure here sends nothing.
    if (beforeData) await beforeData(envelope.accepted);
    await sendData(session.channel, message, envelope);
    try { await session.channel.command('QUIT'); } catch { /* delivery was accepted before QUIT */ }
    return envelope;
  } catch (error) {
    // Greeting, EHLO, STARTTLS and AUTH failures say nothing about this message.
    if (inSetup) (error as SmtpError).retryable = true;
    throw error;
  } finally {
    clearTimeout(absoluteDeadline);
    session.channel.stop();
    if (!session.socket.destroyed) session.socket.end();
  }
}

// Connects, secures and signs in without sending anything.
export async function checkSmtp({ host, port, secure, auth, timeoutMs = 10_000, ca, servername, helo = 'postry.local' }: Omit<SmtpTransport, 'host'> & { host: string }): Promise<void> {
  const tls = { host, port: port!, timeoutMs, rejectUnauthorized: true, servername, ca };
  const socket = await connectSocket(tls, secure === 'tls');
  const session = { socket, channel: new SmtpChannel(socket) };
  const deadline = setTimeout(() => session.socket.destroy(Object.assign(new Error('SMTP transaction deadline exceeded'), { code: 'ETIMEDOUT' })), timeoutMs * 3);
  try {
    await openSession(session, { ...tls, secure: secure as string, helo, auth });
    try { await session.channel.command('QUIT'); } catch { /* already signed in */ }
  } finally {
    clearTimeout(deadline);
    session.channel.stop();
    if (!session.socket.destroyed) session.socket.end();
  }
}

async function mailExchangers(domain: string, mxHost: string | undefined, mxResolver: NonNullable<DirectSmtpOptions['mxResolver']>) {
  let records: Array<{ exchange: string; priority: number }>;
  try { records = mxHost ? [{ exchange: mxHost, priority: 0 }] : await mxResolver(domain); }
  catch (thrown) {
    const error = thrown as SmtpError;
    if (error.code !== 'ENODATA') {
      const retryable = error.code !== 'ENOTFOUND';
      throw Object.assign(error, { retryable, code: retryable ? 'SMTP_MX_TEMPORARY_FAILURE' : 'SMTP_MX_NOT_FOUND' });
    }
    records = [];
  }
  if (!records.length) return [{ exchange: domain, priority: 0 }];
  // A lone "." is a null MX (RFC 7505).
  const usable = records.filter((record) => record.exchange !== '.').sort((a, b) => a.priority - b.priority);
  if (!usable.length) throw Object.assign(new Error('recipient domain has no mail exchanger'), { code: 'SMTP_MX_NOT_FOUND', retryable: false });
  return usable;
}

// Under a policy the exchange must be listed and prove its own name over TLS.
function enforcedTls(allowed: ((exchange: string) => boolean) | null | undefined, exchange: string, secure: DirectSmtpOptions['secure']): Partial<SmtpSendOptions> {
  if (!allowed) return {};
  // Never permanent: the policy or the MX records may be changing (RFC 8461 section 5.1).
  if (!allowed(exchange)) throw smtpFailure('MX is not allowed by the MTA-STS policy', 'SMTP_MTA_STS_MX_MISMATCH', { retryable: true });
  return { secure: secure === 'tls' ? 'tls' : 'required-starttls', rejectUnauthorized: true, servername: exchange };
}

export async function sendDirectSmtp({ sender, recipient, message, mxResolver = resolveMx, mxHost, allowPrivateMx = false, mxPolicy, ...options }: DirectSmtpOptions): Promise<Envelope> {
  const at = recipient.lastIndexOf('@');
  const recipientDomain = domainToASCII(recipient.slice(at + 1));
  if (at < 0 || !recipientDomain) throw new TypeError('recipient domain is invalid');
  const ordered = await mailExchangers(recipientDomain, mxHost, mxResolver);
  // A pinned host is the operator's choice, not the recipient domain's.
  const allowed = mxHost ? null : await mxPolicy?.(recipientDomain);
  let lastError;
  for (const record of ordered) {
    try {
      const enforced = enforcedTls(allowed, record.exchange, options.secure);
      let host = record.exchange;
      const addresses = isIP(host) ? [{ address: host, family: isIP(host) }] : await lookup(host, { all: true, verbatim: true });
      if (!addresses.length || (!allowPrivateMx && addresses.some(({ address }) => blockedAddress(address)))) throw privateMxError();
      // Connect to the checked address so that DNS cannot change between policy and connect.
      host = (addresses.find(({ family }) => family === 4) ?? addresses[0]!).address;
      return await sendSmtp({ ...options, host, sender, recipients: [recipient], message,
        servername: options.servername ?? record.exchange, ...enforced });
    } catch (thrown) {
      const error = thrown as SmtpError;
      lastError = error;
      // Another MX cannot help a permanent rejection, and after an uncertain one it could duplicate.
      if (error.deliveryUncertain || (error.retryable === false && error.code !== 'SMTP_PRIVATE_MX_BLOCKED')) throw error;
    }
  }
  if (lastError) throw lastError;
  throw Object.assign(new Error('no usable MX records'), { code: 'SMTP_MX_NOT_FOUND', retryable: false });
}
