import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createTransport } from 'nodemailer';
import { DatabaseSync } from 'node:sqlite';
import { Postry } from '../src/index.js';
import { PostryClient } from '../src/client.js';

async function fixture(t, options = {}) {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-test-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const mail = await Postry.create({ mode: 'local', dataDir, ...options });
  t.after(() => mail.close());
  const tenant = mail.createTenant({ name: 'test' });
  const project = mail.createProject({ tenantId: tenant.id, name: 'suite' });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'test-key' });
  return { dataDir, mail, tenant, project, key };
}

const payload = (apiKey, extra = {}) => ({
  apiKey,
  from: 'sender@example.test',
  to: ['reader@example.test'],
  subject: 'Local test',
  text: 'Captured without public delivery.',
  ...extra,
});

test('creates tenant, project and key; key secret is not stored in the database', async (t) => {
  const { mail, key } = await fixture(t);
  assert.match(key.secret, /^ptry_/);
  const stored = mail.db.prepare('SELECT digest FROM api_keys WHERE id=?').get(key.id).digest;
  assert.equal(Buffer.from(stored).includes(Buffer.from(key.secret)), false);
});

test('migrates the original completed-job schema without losing data', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-legacy-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const db = new DatabaseSync(join(dataDir, 'postry.sqlite'));
  db.exec(`
    CREATE TABLE tenants(id TEXT PRIMARY KEY,name TEXT NOT NULL,created_at TEXT NOT NULL);
    CREATE TABLE projects(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,name TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(tenant_id,id));
    CREATE TABLE messages(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,from_address TEXT NOT NULL,to_json TEXT NOT NULL,
      subject TEXT NOT NULL,text_body TEXT NOT NULL,html_body TEXT NOT NULL,status TEXT NOT NULL,idempotency_key TEXT,payload_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,UNIQUE(tenant_id,project_id,id));
    CREATE TABLE jobs(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,message_id TEXT NOT NULL,status TEXT NOT NULL,
      created_at TEXT NOT NULL,completed_at TEXT NOT NULL);
    INSERT INTO tenants VALUES('tenant-old','old','2026-01-01T00:00:00.000Z');
    INSERT INTO projects VALUES('project-old','tenant-old','old','2026-01-01T00:00:00.000Z');
    INSERT INTO messages VALUES('message-old','tenant-old','project-old','a@example.test','["b@example.test"]','old','body','',
      'captured_local',NULL,'old-hash','2026-01-01T00:00:00.000Z');
    INSERT INTO jobs VALUES('job-old','tenant-old','project-old','message-old','completed_local_capture',
      '2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z');
  `);
  db.close();
  const mail = await Postry.create({ dataDir });
  t.after(() => mail.close());
  const migrated = mail.db.prepare('SELECT status,attempts,available_at,completed_at FROM jobs WHERE id=?').get('job-old');
  assert.equal(migrated.status, 'completed_local_capture');
  assert.equal(migrated.attempts, 0);
  assert.equal(migrated.available_at, '2026-01-01T00:00:00.000Z');
  assert.equal(migrated.completed_at, '2026-01-01T00:00:00.000Z');
});

test('durable queue survives restart and captures idempotently', async (t) => {
  const { dataDir, mail, key } = await fixture(t);
  const first = mail.send(payload(key.secret, { idempotencyKey: 'retry-1' }));
  assert.equal(first.status, 'queued');
  assert.equal(first.duplicate, false);
  assert.deepEqual(mail.queueStats({ apiKey: key.secret }), { queued: 1 });
  await mail.close();
  const reopened = await Postry.create({ dataDir });
  t.after(() => reopened.close());
  assert.deepEqual(reopened.queueStats({ apiKey: key.secret }), { queued: 1 });
  assert.deepEqual(reopened.processNext({ workerId: 'restart-worker' }), { id: first.id, status: 'captured_local' });
  const duplicate = reopened.send(payload(key.secret, { idempotencyKey: 'retry-1' }));
  assert.deepEqual(duplicate, { id: first.id, status: 'captured_local', duplicate: true });
  const records = reopened.listMessages({ apiKey: key.secret });
  assert.equal(records.length, 1);
  assert.equal(records[0].status, 'captured_local');
  assert.equal(reopened.db.prepare('SELECT count(*) AS count FROM local_captures WHERE message_id=?').get(first.id).count, 1);
});

test('rejects a revoked key and rejects a key scoped to another project', async (t) => {
  const { mail, key, tenant } = await fixture(t);
  const otherProject = mail.createProject({ tenantId: tenant.id, name: 'other' });
  assert.throws(() => mail.createMailbox({ tenantId: tenant.id, projectId: otherProject.id, address: 'x@example.test', apiKey: key.secret }), { statusCode: 401 });
  assert.equal(mail.revokeApiKey({ tenantId: tenant.id, projectId: key.projectId, keyId: key.id }), true);
  assert.throws(() => mail.send(payload(key.secret)), { statusCode: 401 });
});

test('validates message header injection and payload size', async (t) => {
  const { mail, key } = await fixture(t);
  assert.throws(() => mail.send(payload(key.secret, { subject: 'hello\r\nBcc: victim@example.test' })), { statusCode: 400 });
  assert.throws(() => mail.send(payload(key.secret, { text: 'x'.repeat(1024 * 1024) })), { statusCode: 413 });
});

test('loopback API exposes scoped mailbox, queue and message flows', async (t) => {
  const { mail, tenant, key } = await fixture(t);
  assert.throws(() => mail.listen({ host: '0.0.0.0' }), /loopback/);
  assert.throws(() => mail.listenSmtp({ host: '0.0.0.0' }), /loopback/);
  const address = await mail.listen({ port: 0 });
  t.after(() => address.close());
  const client = new PostryClient({ baseUrl: `http://127.0.0.1:${address.port}`, apiKey: key.secret });
  const mailbox = await client.createMailbox('reader@local.test');
  assert.equal(mailbox.address, 'reader@local.test');
  const sent = await client.send({ from: 'sender@example.test', to: ['reader@example.test'], subject: 'API', text: 'works' }, { idempotencyKey: 'http-1' });
  assert.equal(sent.status, 'queued');
  assert.deepEqual((await client.queueStats()).data, { queued: 1 });
  assert.deepEqual(mail.processNext(), { id: sent.id, status: 'captured_local' });
  const listed = await client.listMessages();
  assert.equal(listed.data.length, 1);
  assert.equal(listed.data[0].id, sent.id);
  const otherTenant = mail.createTenant({ name: 'other' });
  const otherProject = mail.createProject({ tenantId: otherTenant.id, name: 'other' });
  const otherKey = mail.createApiKey({ tenantId: otherTenant.id, projectId: otherProject.id, name: 'other-key' });
  assert.throws(() => mail.createMailbox({ address: 'reader@local.test', apiKey: otherKey.secret }), { statusCode: 409 });
  const otherMailbox = mail.createMailbox({ address: 'other@local.test', apiKey: otherKey.secret });
  assert.notEqual(otherMailbox.tenantId, tenant.id);
  await assert.rejects(client.listMailboxMessages(otherMailbox.id), { status: 404 });
  assert.throws(() => new PostryClient({ baseUrl: 'http://example.com', apiKey: key.secret }), /loopback/);
});

test('expired queue lease is reclaimed and stale worker cannot complete it', async (t) => {
  const { mail, key } = await fixture(t);
  const message = mail.send(payload(key.secret));
  const firstLease = mail.claimJob({ workerId: 'worker-a', leaseMs: 30_000 });
  assert.equal(firstLease.messageId, message.id);
  mail.db.prepare('UPDATE jobs SET lease_expires_at=? WHERE id=?').run(new Date(Date.now() - 1000).toISOString(), firstLease.id);
  const recovered = mail.claimJob({ workerId: 'worker-b', leaseMs: 30_000 });
  assert.equal(recovered.messageId, message.id);
  assert.equal(recovered.attempts, 2);
  assert.equal(mail.completeJob({ jobId: firstLease.id, workerId: 'worker-a' }), false);
  assert.equal(mail.completeJob({ jobId: recovered.id, workerId: 'worker-b' }), true);
  assert.equal(mail.db.prepare('SELECT count(*) AS count FROM local_captures WHERE message_id=?').get(message.id).count, 1);
});

test('background worker drains the persistent queue', async (t) => {
  const { mail, key } = await fixture(t);
  const queued = mail.send(payload(key.secret));
  const worker = mail.startWorker({ workerId: 'background-worker', pollIntervalMs: 10 });
  t.after(() => worker.close());
  assert.equal(mail.listMessages({ apiKey: key.secret })[0].id, queued.id);
  assert.equal(mail.listMessages({ apiKey: key.secret })[0].status, 'captured_local');
});

test('queue backpressure and bounded retry exhaustion are visible', async (t) => {
  const { mail, key } = await fixture(t, { queue: { maxPendingJobs: 1 } });
  const message = mail.send(payload(key.secret));
  assert.throws(() => mail.send(payload(key.secret, { subject: 'Second' })), { statusCode: 503 });
  let job = mail.claimJob({ workerId: 'retry-worker' });
  assert.equal(mail.failJob({ jobId: job.id, workerId: 'retry-worker', retryDelayMs: 0, maxAttempts: 2 }), true);
  job = mail.claimJob({ workerId: 'retry-worker' });
  assert.equal(job.attempts, 2);
  assert.equal(mail.failJob({ jobId: job.id, workerId: 'retry-worker', retryDelayMs: 0, maxAttempts: 2 }), true);
  assert.equal(mail.listMessages({ apiKey: key.secret })[0].status, 'failed');
  assert.equal(mail.db.prepare('SELECT status,last_error_code FROM jobs WHERE message_id=?').get(message.id).status, 'failed');
});

test('loopback SMTP receiver rejects relay and durably stores accepted MIME before 250', async (t) => {
  const { mail, key, tenant, project } = await fixture(t);
  const mailbox = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'inbox@local.test', apiKey: key.secret });
  const smtp = await mail.listenSmtp({ port: 0, maxMessageBytes: 32 * 1024 });
  t.after(() => smtp.close());
  const transport = createTransport({ host: '127.0.0.1', port: smtp.port, secure: false, ignoreTLS: true, connectionTimeout: 3000, greetingTimeout: 3000, socketTimeout: 5000 });
  t.after(() => transport.close());
  const accepted = await transport.sendMail({ from: 'sender@example.test', to: mailbox.address, subject: 'SMTP fixture', text: 'stored durably' });
  assert.equal(accepted.accepted[0], mailbox.address);
  const stored = mail.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id });
  assert.equal(stored.length, 1);
  assert.equal(stored[0].subject, 'SMTP fixture');
  assert.equal(stored[0].text.trim(), 'stored durably');
  assert.ok(mail.db.prepare('SELECT raw_mime FROM inbound_messages WHERE id=?').get(stored[0].id).raw_mime.length > 0);
  await assert.rejects(transport.sendMail({ from: 'sender@example.test', to: 'relay@outside.test', subject: 'No relay', text: 'deny' }));
  await assert.rejects(transport.sendMail({ from: 'sender@example.test', to: mailbox.address, subject: 'Too large', text: 'x'.repeat(40 * 1024) }));
  assert.equal(mail.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id }).length, 1);
});
