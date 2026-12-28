import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import { simpleParser } from 'mailparser';
import { verifyDkim } from '../../../src/dkim.js';
import { evaluateSpf } from '../../../src/domain-auth.js';
import { parseDeliveryStatusReport } from '../../../src/dsn.js';
import { createMimeMessage } from '../../../src/mime.js';
import { sendDirectSmtp } from '../../../src/smtp-transport.js';
import { deliver, dns, fixture, message, sink } from './helpers.mjs';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const keyRecord = `v=DKIM1; k=rsa; p=${publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`;
const resolver = dns({ 's._domainkey.a.test': keyRecord });
const sha = (value) => createHash('sha256').update(value).digest('base64');
const rsa = (value) => createSign('RSA-SHA256').update(value).sign(privateKey, 'base64');
const probe = 'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=a.test; s=s; h=from; bh=AAAA; b=AAAA\r\nFrom: x@a.test\r\n\r\n';
const elapsed = async (operation) => { const start = performance.now(); await operation(); return Math.round(performance.now() - start); };

test('V2-002 DKIM body canonicalization is linear (100 kB of spaces)', async () => {
  const ms = await elapsed(() => verifyDkim(`${probe}${' '.repeat(100_000)}x\r\n`, resolver));
  assert.ok(ms < 1000, `${ms} ms of synchronous CPU for a 100 kB body`);
});

test('V2-002 one inbound message cannot freeze the engine', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp({ domainAuth: { verifyDmarc: true, resolver: dns({}) } });
  let last = performance.now();
  let stall = 0;
  const ticker = setInterval(() => { stall = Math.max(stall, performance.now() - last); last = performance.now(); }, 20);
  await deliver(smtp.port, { data: `${probe.replaceAll('a.test', 'evil.test')}${' '.repeat(150_000)}x`, timeoutMs: 120_000 });
  clearInterval(ticker);
  assert.ok(stall < 1000, `event loop blocked for ${Math.round(stall)} ms by a ${150_000} byte message`);
});

test('V2-003 DSN detection is linear on a hostile header line (128 kB)', async () => {
  const raw = `Content-Type: ${'multipart/report'.repeat(8192)}\r\n\r\nx`;
  const ms = await elapsed(() => parseDeliveryStatusReport(raw));
  assert.ok(ms < 1000, `${ms} ms of synchronous CPU`);
});

for (const from of ['From: "ceo@victim.test":;', 'From: <>', 'From: ceo', 'From: victim.test:;']) {
  test(`V2-004 DMARC cannot be skipped with ${from}`, async (t) => {
    const { mail, key } = await fixture(t);
    mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
    const smtp = await mail.listenSmtp({ domainAuth: { verifyDmarc: true, resolver: dns({ '_dmarc.victim.test': 'v=DMARC1; p=reject' }) } });
    const reply = await deliver(smtp.port, { data: `${from}\r\nSubject: s\r\n\r\nx` });
    assert.match(reply, /^5/, `server answered ${reply}`);
  });
}

test('V2-005 DKIM verifies a valid simple/simple signature', async () => {
  const body = 'two  spaces  kept\r\n';
  const from = 'From: x@a.test';
  const unsigned = `DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=a.test; s=s; h=from; bh=${sha(body)}; b=`;
  const signature = rsa(`${from}\r\n${unsigned}`);
  const result = await verifyDkim(`${unsigned}${signature}\r\n${from}\r\n\r\n${body}`, resolver);
  assert.equal(result.status, 'pass', JSON.stringify(result));
});

test('V2-005 DKIM accepts whitespace around the colons of h=', async () => {
  const body = 'x\r\n';
  const value = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=a.test; s=s; h=from : subject; bh=${sha(body)}; b=`;
  const signature = rsa(`from:x@a.test\r\nsubject:s\r\ndkim-signature:${value}`); // no trailing CRLF (RFC 6376 3.7)
  const result = await verifyDkim(`DKIM-Signature: ${value}${signature}\r\nFrom: x@a.test\r\nSubject: s\r\n\r\n${body}`, resolver);
  assert.equal(result.status, 'pass', JSON.stringify(result));
});

test('V2-006 SPF applies redirect= only after the mechanisms', async () => {
  const result = await evaluateSpf({ ip: '192.0.2.1', mailFrom: 'x@a.test',
    resolver: dns({ 'a.test': 'v=spf1 redirect=other.test ip4:192.0.2.1', 'other.test': 'v=spf1 -all' }) });
  assert.equal(result.result, 'pass', JSON.stringify(result));
});

for (const address of ['127.0.0.1', '10.0.0.1', '169.254.169.254']) {
  test(`POSTRY-019 direct delivery refuses an MX pointing to ${address}`, async (t) => {
    const smtp = await sink(t);
    let refused;
    try {
      await sendDirectSmtp({ sender: 'x@a.test', recipient: 'r@evil.test', message: 'Subject: s\r\n\r\nx\r\n', port: smtp.port, timeoutMs: 500,
        mxResolver: async () => [{ exchange: address, priority: 1 }] });
    } catch (error) { refused = error; }
    assert.ok(refused && /private|loopback|blocked|not allowed/i.test(refused.message), refused?.message ?? 'delivered to an internal address');
  });
}

test('V2-007 a session that drips replies forever is cut off', async (t) => {
  const { createServer } = await import('node:net');
  let timer;
  const server = createServer((socket) => { socket.on('error', () => {}); timer = setInterval(() => socket.write('220-wait\r\n'), 100); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { sendSmtp } = await import('../../../src/smtp-transport.js');
  const attempt = sendSmtp({ host: '127.0.0.1', port: server.address().port, sender: 'x@a.test', recipients: ['r@b.test'], message: 'x', timeoutMs: 300 })
    .then(() => 'sent', () => 'failed');
  const outcome = await Promise.race([attempt, new Promise((resolve) => setTimeout(() => resolve('still open'), 4000))]);
  clearInterval(timer);
  server.close();
  assert.notEqual(outcome, 'still open', 'no absolute deadline: only an idle timeout');
});

test('V2-008 every subject the API accepts can actually be delivered', async (t) => {
  const smtp = await sink(t);
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  mail.send(message(key.secret, { subject: 'x'.repeat(998) }));
  const result = await mail.deliverNext();
  assert.equal(result.status, 'accepted_by_smtp', JSON.stringify(result));
});

test('V2-009 fuzz: subjects survive MIME encoding unchanged and without blank folded lines', async () => {
  let seed = 7;
  const random = (n) => (seed = (seed * 48271) % 2147483647) % n;
  const alphabet = ['a', 'b', 'word', ' ', ' ', '  ', ', ', 'ñ', '漢', '=?', '?=', ';', '"'];
  const broken = [];
  for (let i = 0; i < 600; i += 1) {
    const subject = Array.from({ length: 5 + random(120) }, () => alphabet[random(alphabet.length)]).join('').trim().slice(0, 900);
    let out;
    try { out = createMimeMessage({ from: 'x@a.test', to: ['r@b.test'], subject, text: 't' }); } catch (error) { broken.push({ subject, error: error.message }); continue; }
    const headers = out.slice(0, out.indexOf('\r\n\r\n')).split('\r\n');
    const parsed = (await simpleParser(out)).subject ?? '';
    if (headers.some((line) => !line.trim()) || parsed !== subject) broken.push({ subject, parsed });
  }
  assert.equal(broken.length, 0, `${broken.length}/600 altered; first: ${JSON.stringify(broken[0])}`);
});

test('V2-010 a non-ASCII address is not put on the wire without SMTPUTF8', async (t) => {
  const smtp = await sink(t);
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  let rejected = false;
  try { mail.send(message(key.secret, { from: 'josé@a.test' })); await mail.deliverNext(); } catch { rejected = true; }
  assert.ok(rejected || smtp.received.length === 0, 'raw 8-bit address sent to a peer that never advertised SMTPUTF8');
});

// Interop with an independent implementation (nodemailer is already installed as a transitive dependency).
test('V2-016 DKIM verifies a signature produced by another implementation', async () => {
  const { createRequire } = await import('node:module');
  const DKIM = createRequire(import.meta.url)('nodemailer/lib/dkim');
  const pem = privateKey.export({ format: 'pem', type: 'pkcs8' });
  const raw = createMimeMessage({ from: 'x@a.test', to: ['r@b.test'], subject: 'interop', text: 'hello' });
  let signed = '';
  for await (const chunk of new DKIM({ domainName: 'a.test', keySelector: 's', privateKey: pem }).sign(raw)) signed += chunk;
  const result = await verifyDkim(signed, resolver);
  assert.equal(result.status, 'pass', JSON.stringify(result));
});
