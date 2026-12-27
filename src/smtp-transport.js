import { connect as connectNet, isIP, BlockList } from 'node:net';
import { connect as connectTls } from 'node:tls';
import { resolveMx, lookup } from 'node:dns/promises';
import { domainToASCII } from 'node:url';

function smtpError(response) {
  const responseCode = Number(response.slice(0, 3));
  // 530/534/535/538 are authentication configuration errors: keep the mail queued.
  const retryable = (responseCode >= 400 && responseCode < 500) || [530, 534, 535, 538].includes(responseCode);
  return Object.assign(new Error('SMTP peer rejected a command'), { responseCode, retryable, code: retryable ? 'SMTP_TEMPORARY_REJECTION' : 'SMTP_PERMANENT_REJECTION' });
}

class SmtpChannel {
  constructor(socket, { maxLineBytes = 8192, maxResponseBytes = 65536 } = {}) {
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

  write(data) {
    if (this.failed) return Promise.reject(this.failed);
    return new Promise((resolve, reject) => this.socket.write(data, (error) => error ? reject(error) : resolve()));
  }

  async command(line) {
    const response = this.response();
    response.catch(() => {}); // a failed write must not leave this rejection unhandled
    await this.write(`${line}\r\n`);
    return response;
  }

  response() {
    if (this.failed) return Promise.reject(this.failed);
    return new Promise((resolve, reject) => this.pending.push({ resolve, reject }));
  }

  stop() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('error', this.onError);
  }
}

function expect(lines, accepted) {
  const response = lines.at(-1) ?? '';
  if (!accepted.includes(Number(response.slice(0, 3)))) throw smtpError(response);
  return lines;
}

async function connectSocket(options, useTls) {
  const { host, port, timeoutMs, rejectUnauthorized, servername, ca } = options;
  const socket = useTls
    ? connectTls({ host, port, timeout: timeoutMs, rejectUnauthorized, servername: servername ?? (host.includes(':') || /^\d+(?:\.\d+){3}$/.test(host) ? undefined : host), ca })
    : connectNet({ host, port, timeout: timeoutMs });
  socket.setTimeout(timeoutMs, () => socket.destroy(Object.assign(new Error('SMTP connection timed out'), { code: 'ETIMEDOUT', retryable: true })));
  await new Promise((resolve, reject) => {
    const event = useTls ? 'secureConnect' : 'connect';
    const onError = (error) => { socket.removeListener(event, onReady); reject(error); };
    const onReady = () => { socket.removeListener('error', onError); resolve(); };
    socket.once('error', onError);
    socket.once(event, onReady);
  });
  return socket;
}

function dotStuff(message) {
  // Bare CR or LF becomes CRLF so that no peer can see a different end of data.
  let normalized = message.replace(/\r\n|\r|\n/g, '\r\n');
  while (normalized.endsWith('\r\n\r\n')) normalized = normalized.slice(0, -2);
  if (!normalized.endsWith('\r\n')) normalized += '\r\n';
  return `${normalized.replace(/(^|\r\n)\./g, '$1..')}.\r\n`;
}

function encodeXtext(value) {
  return [...Buffer.from(value, 'utf8')].map((byte) => byte < 33 || byte > 126 || byte === 43 || byte === 61
    ? `+${byte.toString(16).toUpperCase().padStart(2, '0')}` : String.fromCharCode(byte)).join('');
}

// Special-purpose ranges (IANA registries). BlockList also applies the IPv4 rules to IPv4-mapped IPv6.
const nonPublic = new BlockList();
for (const [network, prefix] of /** @type {Array<[string, number]>} */ ([['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]])) nonPublic.addSubnet(network, prefix, 'ipv4');
for (const [network, prefix] of /** @type {Array<[string, number]>} */ ([['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 32], ['2002::', 16],
  ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8]])) nonPublic.addSubnet(network, prefix, 'ipv6');
const blockedAddress = (address) => nonPublic.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');
const privateMxError = () => Object.assign(new Error('private or non-public MX address is blocked'), { code: 'SMTP_PRIVATE_MX_BLOCKED', retryable: false });
const nonAscii = /[^\x00-\x7f]/;

/** @param {any} options */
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
}) {
  if (typeof host !== 'string' || !host || /[\r\n]/.test(host)) throw new TypeError('SMTP host is invalid');
  if (typeof helo !== 'string' || !/^[a-z0-9.-]+$/i.test(helo)) throw new TypeError('SMTP EHLO name is invalid');
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('SMTP port is invalid');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 120_000) throw new TypeError('SMTP timeoutMs is invalid');
  if (!Number.isInteger(sessionTimeoutMs) || sessionTimeoutMs < timeoutMs || sessionTimeoutMs > 1_200_000) throw new TypeError('SMTP sessionTimeoutMs is invalid');
  if (!['starttls', 'required-starttls', 'tls'].includes(secure)) throw new TypeError('SMTP secure must be starttls, required-starttls or tls');
  if (typeof sender !== 'string' || /[\r\n<>]/.test(sender) || !Array.isArray(recipients) || !recipients.length || recipients.some((recipient) => typeof recipient !== 'string' || /[\r\n<>]/.test(recipient))) {
    throw new TypeError('SMTP envelope is invalid');
  }
  if (typeof message !== 'string' || !message || /\0/.test(message)) throw new TypeError('SMTP message must be non-empty text');
  if (auth && (typeof auth.username !== 'string' || typeof auth.password !== 'string' || !auth.username || !auth.password)) throw new TypeError('SMTP auth is invalid');

  let socket = await connectSocket({ host, port, timeoutMs, rejectUnauthorized, servername, ca }, secure === 'tls');
  const absoluteDeadline = setTimeout(() => socket.destroy(Object.assign(new Error('SMTP transaction deadline exceeded'), { code: 'ETIMEDOUT', retryable: true })), sessionTimeoutMs);
  let channel = new SmtpChannel(socket);
  const finish = () => {
    channel.stop();
    if (!socket.destroyed) socket.end();
  };
  let inSetup = true;
  try {
    expect(await channel.response(), [220]);
    let capabilities = expect(await channel.command(`EHLO ${helo}`), [250]);
    const hasStartTls = capabilities.some((line) => /\bSTARTTLS\b/i.test(line));
    if (secure === 'required-starttls' && !hasStartTls) {
      throw Object.assign(new Error('SMTP peer does not offer STARTTLS'), { code: 'SMTP_STARTTLS_REQUIRED' });
    }
    if (secure !== 'tls' && hasStartTls) {
      expect(await channel.command('STARTTLS'), [220]);
      channel.stop();
      socket = await new Promise((resolve, reject) => {
        const tlsSocket = connectTls({ socket, timeout: timeoutMs, rejectUnauthorized, servername: servername ?? (host.includes(':') || /^\d+(?:\.\d+){3}$/.test(host) ? undefined : host), ca });
        tlsSocket.once('secureConnect', () => resolve(tlsSocket));
        tlsSocket.once('error', reject);
      });
      channel = new SmtpChannel(socket);
      capabilities = expect(await channel.command(`EHLO ${helo}`), [250]);
    }
    const encrypted = /** @type {any} */ (socket).encrypted === true;
    if (auth) {
      if (!encrypted) throw Object.assign(new Error('SMTP authentication requires TLS'), { code: 'SMTP_AUTH_REQUIRES_TLS' });
      if (!capabilities.some((line) => /\bAUTH(?:\s|=).*PLAIN/i.test(line))) throw Object.assign(new Error('SMTP peer does not offer AUTH PLAIN'), { code: 'SMTP_AUTH_UNAVAILABLE' });
      const token = Buffer.from(`\0${auth.username}\0${auth.password}`).toString('base64');
      expect(await channel.command(`AUTH PLAIN ${token}`), [235]);
    }
    const utf8 = nonAscii.test(sender) || recipients.some((recipient) => nonAscii.test(recipient));
    if (utf8 && !capabilities.some((line) => /\bSMTPUTF8\b/i.test(line))) {
      throw Object.assign(new Error('SMTP peer does not support SMTPUTF8'), { code: 'SMTPUTF8_UNAVAILABLE', retryable: false });
    }
    inSetup = false;
    const supportsDsn = capabilities.some((line) => /\bDSN\b/i.test(line));
    const mailParams = supportsDsn && envelopeId ? ` RET=HDRS ENVID=${encodeXtext(envelopeId)}` : '';
    expect(await channel.command(`MAIL FROM:<${sender}>${mailParams}${utf8 ? ' SMTPUTF8' : ''}`), [250]);
    const accepted = [];
    const rejected = [];
    for (const recipient of recipients) {
      const rcptParams = supportsDsn ? ` NOTIFY=FAILURE,DELAY${nonAscii.test(recipient) ? '' : ` ORCPT=rfc822;${encodeXtext(recipient)}`}` : '';
      try { expect(await channel.command(`RCPT TO:<${recipient}>${rcptParams}`), [250, 251]); accepted.push(recipient); }
      catch (error) { rejected.push({ recipient, code: error.responseCode ?? 451 }); }
    }
    if (!accepted.length) {
      const error = Object.assign(new Error('SMTP peer rejected every recipient'), { code: 'SMTP_RECIPIENT_REJECTED', retryable: rejected.some((item) => item.code < 500), rejected });
      throw error;
    }
    expect(await channel.command('DATA'), [354]);
    // Lets the caller record that the message is about to leave; a failure here sends nothing.
    if (beforeData) await beforeData(accepted);
    try {
      const dataResponse = channel.response();
      dataResponse.catch(() => {});
      await channel.write(dotStuff(message));
      expect(await dataResponse, [250]);
    } catch (error) {
      if (error.responseCode >= 400 && error.responseCode < 600) {
        error.rejected = [...rejected, ...accepted.map((recipient) => ({ recipient, code: error.responseCode }))];
      } else {
        // No definitive reply: the peer may or may not have the message.
        Object.assign(error, { code: 'SMTP_DELIVERY_UNCERTAIN', deliveryUncertain: true, retryable: false });
      }
      throw error;
    }
    try { await channel.command('QUIT'); } catch { /* delivery was accepted before QUIT */ }
    return { accepted, rejected };
  } catch (error) {
    // Greeting, EHLO, STARTTLS and AUTH failures say nothing about this message.
    if (inSetup) error.retryable = true;
    throw error;
  } finally {
    clearTimeout(absoluteDeadline);
    finish();
  }
}

export async function sendDirectSmtp({ sender, recipient, message, mxResolver = resolveMx, mxHost, allowPrivateMx = false, ...options }) {
  const at = recipient.lastIndexOf('@');
  const recipientDomain = domainToASCII(recipient.slice(at + 1));
  if (at < 0 || !recipientDomain) throw new TypeError('recipient domain is invalid');
  let mxRecords;
  try { mxRecords = mxHost ? [{ exchange: mxHost, priority: 0 }] : await mxResolver(recipientDomain); }
  catch (error) {
    if (error.code === 'ENODATA') mxRecords = [];
    else {
    error.retryable = !['ENOTFOUND', 'ENODATA', 'ENOTFOUND'].includes(error.code);
    error.code = error.retryable ? 'SMTP_MX_TEMPORARY_FAILURE' : 'SMTP_MX_NOT_FOUND';
    throw error;
    }
  }
  if (mxRecords.length && mxRecords.every((record) => record.exchange === '.')) {
    throw Object.assign(new Error('recipient domain has no mail exchanger'), { code: 'SMTP_MX_NOT_FOUND', retryable: false });
  }
  if (!mxRecords.length) mxRecords = [{ exchange: recipientDomain, priority: 0 }];
  const ordered = [...mxRecords].filter((record) => record.exchange !== '.').sort((a, b) => a.priority - b.priority);
  let lastError;
  for (const record of ordered) {
    try {
      let host = record.exchange;
      const addresses = isIP(host) ? [{ address: host, family: isIP(host) }] : await lookup(host, { all: true, verbatim: true });
      if (!addresses.length || (!allowPrivateMx && addresses.some(({ address }) => blockedAddress(address)))) throw privateMxError();
      // Connect to the checked address so that DNS cannot change between policy and connect.
      host = (addresses.find(({ family }) => family === 4) ?? addresses[0]).address;
      return await sendSmtp({ ...options, host, sender, recipients: [recipient], message,
        servername: options.servername ?? record.exchange });
    } catch (error) {
      lastError = error;
      // Another MX cannot help a permanent rejection, and after an uncertain one it could duplicate.
      if (error.deliveryUncertain || (error.retryable === false && error.code !== 'SMTP_PRIVATE_MX_BLOCKED')) throw error;
    }
  }
  if (lastError) throw lastError;
  throw Object.assign(new Error('no usable MX records'), { code: 'SMTP_MX_NOT_FOUND', retryable: false });
}
