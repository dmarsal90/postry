// Each test asserts the CORRECT behaviour: a failure reproduces the finding named in the title.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createMimeMessage } from '../../src/mime.js';
import { parseDeliveryStatusReport } from '../../src/dsn.js';
import { sendSmtp } from '../../src/smtp-transport.js';
import { Postry } from '../../src/index.js';
import { account, fixture, raw, sink } from './helpers.mjs';

const message = (apiKey, extra = {}) => ({ apiKey, from: 'a@a.test', to: ['r@b.test'], subject: 's', text: 't', ...extra });
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

test('POSTRY-004 another tenant cannot break delivery to an alias', async (t) => {
  const { mail, key, tenant, project } = await fixture(t);
  const box = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'box@a.test', apiKey: key.secret });
  mail.createAlias({ apiKey: key.secret, mailboxId: box.id, address: 'sales@a.test' });
  const other = account(mail, 'b');
  assert.throws(() => mail.createMailbox({ apiKey: other.key.secret, address: 'sales@a.test' }), { statusCode: 403 }); // uniform answer: a 409 would reveal the address exists (V2-020)
});

test('POSTRY-004 impact: the victim alias still accepts RCPT afterwards', async (t) => {
  const { mail, key, tenant, project } = await fixture(t);
  const box = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'box@a.test', apiKey: key.secret });
  mail.createAlias({ apiKey: key.secret, mailboxId: box.id, address: 'sales@a.test' });
  try { mail.createMailbox({ apiKey: account(mail, 'b').key.secret, address: 'sales@a.test' }); } catch { /* fixed behaviour */ }
  const smtp = await mail.listenSmtp({ port: 0 });
  const log = await raw(smtp.port, ['EHLO t\r\n', 'MAIL FROM:<x@x.test>\r\n', 'RCPT TO:<sales@a.test>\r\n'], 150);
  assert.match(log, /\n250 Accepted[\s\S]*\n250 Accepted/, log);
});

test('POSTRY-005 a tenant cannot send as a domain it has not proven', async (t) => {
  const { mail } = await fixture(t);
  const other = account(mail, 'b');
  assert.throws(() => mail.send(message(other.key.secret, { from: 'ceo@other-tenant.test' })));
});

test('POSTRY-006 graceful close during delivery does not redeliver after restart', async (t) => {
  const smtp = await sink(t, { delayMs: 600 });
  const transport = { host: '127.0.0.1', port: smtp.port };
  const { mail, dataDir, key } = await fixture(t, { smtpTransport: transport });
  mail.send(message(key.secret));
  let workerError;
  mail.startWorker({ pollIntervalMs: 10, leaseMs: 200_000, onError: (e) => { workerError = e; } });
  await wait(200);
  await mail.close();
  const reopened = await Postry.create({ dataDir, smtpTransport: transport });
  t.after(() => reopened.close());
  const job = reopened.db.prepare('SELECT status FROM jobs').get();
  assert.equal(job.status, 'completed_remote_delivery', `job=${job.status} sent=${smtp.received.length} workerError=${JSON.stringify(workerError)}`);
});

test('POSTRY-007 a delivery slower than its lease is not sent twice', async (t) => {
  const smtp = await sink(t, { delayMs: 500 });
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  mail.send(message(key.secret));
  const first = mail.deliverNext({ workerId: 'w1', leaseMs: 100 });
  await wait(250);
  await Promise.all([first, mail.deliverNext({ workerId: 'w2', leaseMs: 100 })]);
  assert.equal(smtp.received.length, 1);
});

test('POSTRY-020 100 recipients and a long subject stay within 998-octet lines', () => {
  const to = Array.from({ length: 100 }, (_, i) => `recipient-${i}@example.test`);
  const out = createMimeMessage({ from: 'a@a.test', to, subject: 'ñ'.repeat(900), text: 't' });
  const longest = Math.max(...out.split('\r\n').map((line) => line.length));
  assert.ok(longest <= 998, `longest line = ${longest}`);
});

test('POSTRY-020 non-ASCII addresses are not encoded-word mangled', () => {
  const out = createMimeMessage({ from: 'josé@a.test', to: ['r@b.test'], subject: 's', text: 't' });
  assert.doesNotMatch(out, /^From: =\?UTF-8/m);
});

test('POSTRY-021 a DSN with a folded Content-Type is recognised', () => {
  const report = ['Content-Type: multipart/report;', ' report-type=delivery-status; boundary=b', '', '--b',
    'Original-Envelope-Id: 123e4567-e89b-12d3-a456-426614174000', 'Final-Recipient: rfc822; r@b.test', 'Action: failed', 'Status: 5.1.1', '--b--'].join('\r\n');
  assert.ok(parseDeliveryStatusReport(report));
});

test('POSTRY-018 an SMTP peer cannot grow the client buffer without bound', async (t) => {
  const { createServer } = await import('node:net');
  let sent = 0;
  const server = createServer((socket) => {
    socket.on('error', () => {});
    const chunk = Buffer.alloc(1 << 20, 'a');
    const pump = () => { while (sent < 24 && socket.write(chunk)) sent += 1; if (sent < 24) socket.once('drain', () => { sent += 1; pump(); }); };
    pump();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const error = await sendSmtp({ host: '127.0.0.1', port: server.address().port, sender: 'a@a.test', recipients: ['r@b.test'], message: 'x', timeoutMs: 1500 }).catch((e) => e);
  assert.ok(sent < 16, `client accepted ${sent} MiB without a line terminator (${error.code})`);
});

test('POSTRY-022 template rendering bounds its output', async (t) => {
  const { mail, key } = await fixture(t);
  mail.saveTemplate({ apiKey: key.secret, name: 'n', subject: 's', text: '{{x}}'.repeat(2000) });
  assert.throws(() => mail.renderTemplate({ apiKey: key.secret, name: 'n', variables: { x: 'y'.repeat(100_000) } }), { statusCode: 413 });
});

test('POSTRY-023 inbound RCPT per transaction is capped', async (t) => {
  const { mail, key, tenant, project } = await fixture(t);
  const box = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'box@a.test', apiKey: key.secret });
  for (let i = 0; i < 150; i += 1) mail.createAlias({ apiKey: key.secret, mailboxId: box.id, address: `a${i}@a.test` });
  const smtp = await mail.listenSmtp({ port: 0 });
  const result = await sendSmtp({ host: '127.0.0.1', port: smtp.port, sender: 'x@x.test', message: 'Subject: s\r\n\r\nb\r\n',
    recipients: Array.from({ length: 150 }, (_, i) => `a${i}@a.test`), timeoutMs: 10_000 });
  assert.ok(result.accepted.length <= 100, `accepted ${result.accepted.length}; stored ${mail.db.prepare('SELECT count(*) c FROM inbound_messages').get().c} copies`);
});

test('POSTRY-024 the worker drains a backlog faster than one job per poll interval', async (t) => {
  const { mail, key } = await fixture(t);
  for (let i = 0; i < 20; i += 1) mail.send(message(key.secret));
  mail.startWorker();
  await wait(1000);
  assert.equal(mail.queueStats({ apiKey: key.secret }).completed_local_capture, 20, JSON.stringify(mail.queueStats({ apiKey: key.secret })));
});

test('POSTRY-025 queue and listing queries use indexes', async (t) => {
  const { mail } = await fixture(t);
  const plan = (sql) => mail.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all().map((r) => r.detail).join(' | ');
  const queued = plan("SELECT id FROM jobs WHERE status='queued' AND available_at<='z' ORDER BY created_at,id LIMIT 1");
  const expired = plan("SELECT id FROM jobs WHERE status='processing' AND lease_expires_at<='z' ORDER BY created_at,id LIMIT 1");
  const inbox = plan("SELECT id FROM inbound_messages WHERE mailbox_id='m' AND tenant_id='t' AND project_id='p' ORDER BY created_at DESC LIMIT 50");
  assert.doesNotMatch(`${queued} || ${expired} || ${inbox}`, /SCAN|TEMP B-TREE/, `${queued} || ${expired} || ${inbox}`);
});

test('POSTRY-030 the documented README quick start runs', async (t) => {
  const { mail } = await fixture(t);
  assert.doesNotThrow(() => mail.createProject({ tenantId: 'local', name: 'Demo' }));
});

test('POSTRY-031 OpenAPI Event shape matches the response', async (t) => {
  const { mail, key } = await fixture(t);
  mail.send(message(key.secret));
  mail.processNext();
  const [event] = mail.listEvents({ apiKey: key.secret });
  assert.ok('data' in event, `keys=${Object.keys(event)}`);
});

test('POSTRY-040 malformed percent-encoding is a 400, not a 500', async (t) => {
  const { mail, key } = await fixture(t);
  const api = await mail.listen({ port: 0 });
  const response = await fetch(`http://127.0.0.1:${api.port}/api/v1/mailboxes/%zz/messages`, { headers: { authorization: `Bearer ${key.secret}` } });
  assert.equal(response.status, 400);
});

test('POSTRY-046 a temporary 451 is not turned into a permanent bounce within seconds', async (t) => {
  const smtp = await sink(t, { rcpt: '451 greylisted, try later' });
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  mail.send(message(key.secret));
  const started = Date.now();
  let result;
  for (let i = 0; i < 10 && result?.status !== 'bounced'; i += 1) {
    result = await mail.deliverNext() ?? result;
    await wait(1100);
  }
  assert.notEqual(result.status, 'bounced', `bounced after ${Math.round((Date.now() - started) / 1000)} s of temporary errors`);
});
