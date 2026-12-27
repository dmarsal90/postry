import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { PostgresQueue } from '../src/postgres-queue.js';
import { PostgresStore } from '../src/postgres-store.js';
import { PostryClient } from '../src/client.js';
import { Postry } from '../src/index.js';
import { createMimeMessage } from '../src/mime.js';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;

async function verifyDomain(store, key, domain) {
  const created = await store.createDomain({ apiKey: key.secret, domain });
  return store.verifyDomain({ apiKey: key.secret, domain,
    resolver: { resolveTxt: async (name) => name === created.verificationRecord.name ? [[created.verificationRecord.value]] : [] } });
}

test('PostgreSQL queue claims jobs across independent workers and enforces scope and leases', { skip: !connectionString }, async () => {
  const first = new PostgresQueue({ connectionString, maxAttempts: 2 });
  const second = new PostgresQueue({ connectionString, maxAttempts: 2 });
  const tenantId = `tenant-${randomUUID()}`;
  const projectId = `project-${randomUUID()}`;
  const otherProject = `project-${randomUUID()}`;
  try {
    await new PostgresStore({ pool: first.pool }).migrate();
    await first.pool.query('INSERT INTO postry_tenants(id,name) VALUES($1,$2)', [tenantId, 'queue integration']);
    await first.pool.query('INSERT INTO postry_projects(id,tenant_id,name) VALUES($1,$2,$3),($4,$2,$5)',
      [projectId, tenantId, 'queue integration project', otherProject, 'other queue project']);
    const completedId = (await first.enqueue({ tenantId, projectId, payload: { type: 'complete', value: 1 } })).id;
    const retryId = (await first.enqueue({ tenantId, projectId, payload: { type: 'retry', value: 2 } })).id;

    const [jobA, jobB] = await Promise.all([
      first.claim({ workerId: 'worker-a', leaseMs: 1000 }),
      second.claim({ workerId: 'worker-b', leaseMs: 1000 }),
    ]);
    assert.ok(jobA && jobB);
    assert.notEqual(jobA.id, jobB.id);
    assert.equal(await first.complete({ tenantId, projectId: otherProject, jobId: completedId, workerId: jobA.workerId }), false);
    const completed = jobA.payload.type === 'complete' ? jobA : jobB;
    const retried = jobA.payload.type === 'retry' ? jobA : jobB;
    assert.equal(await first.complete({ tenantId, projectId, jobId: completed.id, workerId: completed.workerId }), true);
    const failedOnce = await second.fail({ tenantId, projectId, jobId: retried.id, workerId: retried.workerId, retryDelayMs: 0 });
    assert.equal(failedOnce.status, 'queued');

    const retryJob = await first.claim({ workerId: 'worker-c', leaseMs: 1000 });
    assert.equal(retryJob.id, retryId);
    const failedFinally = await first.fail({ tenantId, projectId, jobId: retryId, workerId: 'worker-c', retryDelayMs: 0 });
    assert.equal(failedFinally.status, 'failed');
    assert.deepEqual(await first.stats({ tenantId, projectId }), { completed: 1, failed: 1 });
    assert.deepEqual(await first.stats({ tenantId, projectId: otherProject }), {});

    const leaseId = (await first.enqueue({ tenantId, projectId, payload: { type: 'lease-recovery' } })).id;
    const expired = await first.claim({ workerId: 'worker-expired', leaseMs: 100 });
    assert.equal(expired.id, leaseId);
    await new Promise((resolve) => setTimeout(resolve, 150));
    const recovered = await second.claim({ workerId: 'worker-recovered', leaseMs: 1000 });
    assert.equal(recovered.id, leaseId);
    assert.equal(await first.complete({ tenantId, projectId, jobId: leaseId, workerId: 'worker-expired' }), false);
    assert.equal(await second.complete({ tenantId, projectId, jobId: leaseId, workerId: 'worker-recovered' }), true);
  } finally {
    await first.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    await Promise.all([first.close(), second.close()]);
  }
});

test('PostgreSQL store persists scoped messages and atomically enqueues durable work', { skip: !connectionString }, async () => {
  const store = new PostgresStore({ connectionString, maxPendingJobs: 1, maxAttempts: 2 });
  let tenantId;
  try {
    await store.migrate();
    const tenant = await store.createTenant({ name: 'postgres integration tenant' });
    tenantId = tenant.id;
    const project = await store.createProject({ tenantId: tenant.id, name: 'queue integration project' });
    const key = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'test key' });
    await verifyDomain(store, key, 'postgres.local.test');
    await verifyDomain(store, key, 'local.test');
    const mailboxAddress = `inbox-${randomUUID()}@postgres.local.test`;
    const mailbox = await store.createMailbox({ apiKey: key.secret, address: mailboxAddress });
    const alias = await store.createAlias({ apiKey: key.secret, mailboxId: mailbox.id, address: `alias-${randomUUID()}@postgres.local.test` });
    assert.equal(mailbox.projectId, project.id);
    assert.equal(alias.mailboxId, mailbox.id);
    assert.equal((await store.pool.query('SELECT digest FROM postry_api_keys WHERE id=$1', [key.id])).rows[0].digest.includes(key.secret), false);

    const payload = { apiKey: key.secret, from: 'sender@local.test', to: ['reader@local.test'], subject: 'Postgres store', text: 'durable', idempotencyKey: 'pg-store-1' };
    const sent = await store.send(payload);
    assert.equal(sent.status, 'queued');
    assert.equal((await store.send(payload)).duplicate, true);
    await assert.rejects(store.send({ ...payload, text: 'different' }), { statusCode: 409 });
    await assert.rejects(store.send({ ...payload, idempotencyKey: 'pg-store-2', subject: 'queue full' }), { statusCode: 503 });
    assert.equal((await store.listMessages({ apiKey: key.secret })).length, 1);
    assert.equal((await store.getMessage({ apiKey: key.secret, id: sent.id })).text, 'durable');

    const job = await store.claimMessage({ workerId: 'postgres-store-worker', leaseMs: 1000 });
    assert.equal(job.payload.messageId, sent.id);
    assert.equal(job.message.text, 'durable');
    assert.equal(await store.completeMessage({ tenantId: tenant.id, projectId: 'wrong-project', jobId: job.id, workerId: job.workerId }), false);
    assert.equal(await store.completeMessage({ tenantId: tenant.id, projectId: project.id, jobId: job.id, workerId: job.workerId }), true);
    assert.equal((await store.getMessage({ apiKey: key.secret, id: sent.id })).status, 'captured_local');
    const reopened = new PostgresStore({ connectionString });
    try { assert.equal((await reopened.getMessage({ apiKey: key.secret, id: sent.id })).status, 'captured_local'); }
    finally { await reopened.close(); }

    const failing = await store.send({ ...payload, idempotencyKey: 'pg-store-fail', subject: 'retry until failed' });
    let failedJob = await store.claimMessage({ workerId: 'postgres-fail-worker-1', leaseMs: 1000 });
    assert.equal(failedJob.payload.messageId, failing.id);
    assert.equal((await store.failMessage({ tenantId: tenant.id, projectId: project.id, jobId: failedJob.id,
      workerId: failedJob.workerId, retryDelayMs: 0 })).status, 'queued');
    failedJob = await store.claimMessage({ workerId: 'postgres-fail-worker-2', leaseMs: 1000 });
    assert.equal(failedJob.payload.messageId, failing.id);
    assert.equal((await store.failMessage({ tenantId: tenant.id, projectId: project.id, jobId: failedJob.id,
      workerId: failedJob.workerId, retryDelayMs: 0 })).status, 'failed');
    assert.equal((await store.getMessage({ apiKey: key.secret, id: failing.id })).status, 'failed');

    await store.saveTemplate({ apiKey: key.secret, name: 'greeting', subject: 'Hi {{name}}', text: 'Hello {{name}}', html: '<b>{{name}}</b>' });
    assert.deepEqual(await store.renderTemplate({ apiKey: key.secret, name: 'greeting', variables: { name: '<A>' } }),
      { subject: 'Hi <A>', text: 'Hello <A>', html: '<b>&lt;A&gt;</b>' });
    const draft = await store.saveDraft({ apiKey: key.secret, from: 'sender@local.test', to: ['reader@local.test'], subject: 'PG draft', text: 'draft body' });
    assert.equal((await store.listDrafts({ apiKey: key.secret })).length, 1);
    const draftSent = await store.sendDraft({ apiKey: key.secret, id: draft.id, idempotencyKey: 'pg-draft-1' });
    const draftJob = await store.claimMessage({ workerId: 'postgres-draft-worker', leaseMs: 1000 });
    assert.equal(draftJob.payload.messageId, draftSent.id);
    assert.equal(await store.completeMessage({ tenantId: tenant.id, projectId: project.id, jobId: draftJob.id, workerId: draftJob.workerId }), true);
    assert.equal((await store.listDrafts({ apiKey: key.secret })).length, 0);

    const api = await store.listenApi({ port: 0 });
    try {
      const client = new PostryClient({ baseUrl: `http://127.0.0.1:${api.port}`, apiKey: key.secret });
      assert.equal((await client.listMailboxes()).data[0].id, mailbox.id);
      assert.equal((await fetch(`http://127.0.0.1:${api.port}/dashboard`)).status, 200);
      const apiSent = await client.send({ from: 'sender@local.test', to: ['reader@local.test'], subject: 'PG HTTP', text: 'http path' },
        { idempotencyKey: 'pg-http-1' });
      assert.equal(apiSent.status, 'queued');
      assert.ok((await client.listMessages()).data.some((message) => message.id === apiSent.id));
      const apiJob = await store.claimMessage({ workerId: 'postgres-api-worker', leaseMs: 1000 });
      assert.equal(apiJob.payload.messageId, apiSent.id);
      assert.equal(await store.completeMessage({ tenantId: tenant.id, projectId: project.id, jobId: apiJob.id, workerId: apiJob.workerId }), true);
    } finally { await api.close(); }

    const workerSent = await store.send({ apiKey: key.secret, from: 'sender@local.test', to: ['reader@local.test'],
      subject: 'Postgres local worker', text: 'captured by worker' });
    const worker = store.startWorker({ pollIntervalMs: 10 });
    try {
      let workerMessage;
      for (let attempt = 0; attempt < 100; attempt += 1) {
        workerMessage = await store.getMessage({ apiKey: key.secret, id: workerSent.id });
        if (workerMessage.status === 'captured_local') break;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      assert.equal(workerMessage.status, 'captured_local');
    } finally { await worker.close(); }

    const inbound = await store.storeInbound({ tenantId: tenant.id, projectId: project.id, mailboxId: mailbox.id,
      envelopeFrom: 'sender@local.test', subject: 'Inbound', text: 'from smtp fixture', rawMime: Buffer.from('Subject: Inbound\r\n\r\nfrom smtp fixture'),
      messageId: '<pg-inbound@local.test>', references: ['<pg-root@local.test>'] });
    assert.equal((await store.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id }))[0].id, inbound.id);
    assert.equal((await store.listThreads({ apiKey: key.secret, mailboxId: mailbox.id })).length, 1);
    const events = await store.listEvents({ apiKey: key.secret });
    assert.ok(events.some((event) => event.type === 'inbound.received'));
    assert.ok(events.some((event) => event.type === 'message.captured_local'));
    assert.ok(events.some((event) => event.type === 'message.failed'));

    const otherTenant = await store.createTenant({ name: 'other postgres tenant' });
    const otherProject = await store.createProject({ tenantId: otherTenant.id, name: 'isolated' });
    const otherKey = await store.createApiKey({ tenantId: otherTenant.id, projectId: otherProject.id, name: 'other key' });
    await assert.rejects(store.getMessage({ apiKey: otherKey.secret, id: sent.id }), { statusCode: 404 });
    await assert.rejects(store.listMailboxMessages({ apiKey: otherKey.secret, mailboxId: mailbox.id }), { statusCode: 404 });
    await assert.rejects(store.createMailbox({ apiKey: otherKey.secret, address: mailboxAddress }), { statusCode: 403 });
    await assert.rejects(store.createMailbox({ apiKey: key.secret, address: mailboxAddress }), { statusCode: 409 });
  } finally {
    if (tenantId) {
      await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
      await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    }
    await store.close();
  }
});

test('PostgreSQL store delivers queued mail through a local Postry SMTP receiver', { skip: !connectionString }, async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-pg-smtp-'));
  const receiver = await Postry.create({ dataDir });
  let listener;
  const store = new PostgresStore({ connectionString, smtpTransport: { host: '127.0.0.1', timeoutMs: 3000 } });
  let tenantId;
  try {
    await store.migrate();
    const receiverTenant = receiver.createTenant({ name: 'pg smtp receiver' });
    const receiverProject = receiver.createProject({ tenantId: receiverTenant.id, name: 'receiver' });
    const receiverKey = receiver.createApiKey({ tenantId: receiverTenant.id, projectId: receiverProject.id, name: 'receiver key' });
    await verifyDomain(receiver, receiverKey, 'local.test');
    const mailbox = receiver.createMailbox({ tenantId: receiverTenant.id, projectId: receiverProject.id, address: 'pg-target@local.test', apiKey: receiverKey.secret });
    listener = await receiver.listenSmtp({ port: 0 });
    store.smtpTransport.port = listener.port;
    const tenant = await store.createTenant({ name: 'pg smtp sender' });
    tenantId = tenant.id;
    const project = await store.createProject({ tenantId, name: 'sender' });
    const key = await store.createApiKey({ tenantId, projectId: project.id, name: 'sender key' });
    await verifyDomain(store, key, 'local.test');
    const sent = await store.send({ apiKey: key.secret, from: 'sender@local.test', to: [mailbox.address], subject: 'Postgres SMTP delivery', text: 'persisted then delivered' });
    const delivery = await store.deliverNext({ workerId: 'postgres-delivery-worker' });
    assert.equal(delivery.id, sent.id);
    assert.equal(delivery.status, 'accepted_by_smtp');
    const inbound = receiver.listMailboxMessages({ apiKey: receiverKey.secret, mailboxId: mailbox.id });
    assert.equal(inbound.length, 1);
    assert.equal(inbound[0].text.trim(), 'persisted then delivered');
  } finally {
    await listener?.close();
    if (tenantId) {
      await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
      await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    }
    await store.close();
    await receiver.close();
    await rm(dataDir, { recursive: true, force: true });
  }
});

test('PostgreSQL SMTP receiver persists mail and rejects unknown recipients', { skip: !connectionString }, async () => {
  const store = new PostgresStore({ connectionString });
  const senderDataDir = await mkdtemp(join(tmpdir(), 'postry-pg-sender-'));
  let tenantId;
  let sender;
  try {
    await store.migrate();
    const tenant = await store.createTenant({ name: 'postgres smtp inbound' });
    tenantId = tenant.id;
    const project = await store.createProject({ tenantId, name: 'receiver' });
    const key = await store.createApiKey({ tenantId, projectId: project.id, name: 'receiver key' });
    await verifyDomain(store, key, 'local.test');
    const mailbox = await store.createMailbox({ apiKey: key.secret, address: `pg-inbound-${randomUUID()}@local.test` });
    const listener = await store.listenSmtp({ port: 0 });
    sender = await Postry.create({ dataDir: senderDataDir,
      smtpTransport: { host: '127.0.0.1', port: listener.port, timeoutMs: 3000 } });
    try {
      const senderTenant = sender.createTenant({ name: 'independent smtp sender' });
      const senderProject = sender.createProject({ tenantId: senderTenant.id, name: 'sender' });
      const senderKey = sender.createApiKey({ tenantId: senderTenant.id, projectId: senderProject.id, name: 'sender key' });
      const senderDomain = sender.createDomain({ apiKey: senderKey.secret, domain: 'local.test' });
      await sender.verifyDomain({ apiKey: senderKey.secret, domain: 'local.test',
        resolver: { resolveTxt: async () => [[senderDomain.verificationRecord.value]] } });
      const sent = sender.send({ apiKey: senderKey.secret, from: 'sender@local.test', to: [mailbox.address],
        subject: 'PostgreSQL inbound SMTP', text: 'accepted and persisted' });
      const delivery = await sender.deliverNext({ workerId: 'sqlite-to-postgres-smtp' });
      assert.equal(delivery.id, sent.id);
      assert.equal(delivery.status, 'accepted_by_smtp');
      const received = await store.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id });
      assert.equal(received.length, 1);
      assert.equal(received[0].text.trim(), 'accepted and persisted');
      const rejected = sender.send({ apiKey: senderKey.secret, from: 'sender@local.test', to: ['unknown@local.test'],
        subject: 'Must reject', text: 'open relay check' });
      const rejectedDelivery = await sender.deliverNext({ workerId: 'sqlite-to-postgres-smtp' });
      assert.equal(rejectedDelivery.id, rejected.id);
      assert.equal(rejectedDelivery.status, 'bounced');
    } finally {
      await listener.close();
      await sender.close();
    }
  } finally {
    if (tenantId) {
      await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
      await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    }
    await store.close();
    await rm(senderDataDir, { recursive: true, force: true });
  }
});

test('PostgresStore.close stops an API listener it owns', { skip: !connectionString }, async () => {
  const store = new PostgresStore({ connectionString });
  let closed = false;
  try {
    const api = await store.listenApi({ port: 0 });
    assert.equal((await fetch(`http://127.0.0.1:${api.port}/api/v1/health`)).status, 200);
    await store.close();
    closed = true;
    await assert.rejects(fetch(`http://127.0.0.1:${api.port}/api/v1/health`));
  } finally {
    if (!closed) await store.close();
  }
});

test('PostgreSQL local capture enforces the project storage quota across concurrent workers', { skip: !connectionString }, async () => {
  const mailboxAddress = `quota-${randomUUID()}@local.test`;
  const message = { from: 'sender@local.test', to: [mailboxAddress], subject: 'quota capture', text: 'x'.repeat(800) };
  const mimeBytes = Buffer.byteLength(createMimeMessage(message, { messageId: '00000000-0000-0000-0000-000000000000' }));
  const storedBytes = mimeBytes + Math.floor(mimeBytes / 2);
  const store = new PostgresStore({ connectionString, maxPendingJobs: 4, limits: { storedBytes } });
  let tenantId;
  try {
    await store.migrate();
    const tenant = await store.createTenant({ name: 'postgres quota race' });
    tenantId = tenant.id;
    const project = await store.createProject({ tenantId, name: 'quota race project' });
    const key = await store.createApiKey({ tenantId, projectId: project.id, name: 'quota race key' });
    await verifyDomain(store, key, 'local.test');
    const mailbox = await store.createMailbox({ apiKey: key.secret, address: mailboxAddress });
    const first = await store.send({ apiKey: key.secret, ...message });
    const second = await store.send({ apiKey: key.secret, ...message });
    const jobs = await Promise.all([
      store.claimMessage({ workerId: 'quota-worker-a' }),
      store.claimMessage({ workerId: 'quota-worker-b' }),
    ]);
    assert.deepEqual(new Set(jobs.map((job) => job.payload.messageId)), new Set([first.id, second.id]));
    await Promise.all(jobs.map((job) => store.completeMessage({ tenantId, projectId: project.id, jobId: job.id, workerId: job.workerId })));
    const { rows: [{ count, used }] } = await store.pool.query(`SELECT count(*)::integer AS count, coalesce(sum(octet_length(raw_mime)),0)::bigint AS used
      FROM postry_inbound_messages WHERE tenant_id=$1 AND project_id=$2 AND mailbox_id=$3`, [tenantId, project.id, mailbox.id]);
    assert.equal(count, 1);
    assert.ok(Number(used) <= storedBytes, `${used} stored bytes exceeded quota ${storedBytes}`);
  } finally {
    if (tenantId) {
      await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
      await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    }
    await store.close();
  }
});

test('PostgreSQL webhook dispatch releases database locks while the endpoint is slow', { skip: !connectionString }, async () => {
  let releaseRequest;
  const requestGate = new Promise((resolve) => { releaseRequest = resolve; });
  let requestStarted;
  const started = new Promise((resolve) => { requestStarted = resolve; });
  const server = createServer(async (request, response) => {
    request.resume();
    requestStarted();
    await requestGate;
    response.writeHead(204).end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const tenantId = `webhook-${randomUUID()}`;
  const projectId = `project-${randomUUID()}`;
  const store = new PostgresStore({ connectionString, webhook: {
    url: `http://127.0.0.1:${port}/events`, secret: 'test-webhook-secret-long-enough', tenantId, projectId,
  } });
  try {
    await store.migrate();
    await store.createTenant({ id: tenantId, name: 'webhook transaction test' });
    await store.createProject({ tenantId, id: projectId, name: 'webhook transaction test' });
    const eventId = randomUUID();
    await store.pool.query(`INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload)
      VALUES($1,$2,$3,'test.event',$4::jsonb)`, [eventId, tenantId, projectId, JSON.stringify({ id: eventId, type: 'test.event' })]);
    const dispatch = store.dispatchEvents();
    await started;
    const queryStart = Date.now();
    await store.pool.query('SELECT 1');
    assert.ok(Date.now() - queryStart < 1000, 'unrelated database query blocked behind webhook request');
    releaseRequest();
    assert.equal(await dispatch, 1);
    const { rows: [event] } = await store.pool.query('SELECT webhook_status FROM postry_events WHERE id=$1', [eventId]);
    assert.equal(event.webhook_status, 'sent');
  } finally {
    releaseRequest();
    await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    await store.close();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('PostgreSQL encryption upgrades pe1 and rejects ciphertext moved between fields', { skip: !connectionString }, async () => {
  const encryptionKey = Buffer.alloc(32, 0x42);
  const encryption = { activeKey: 'k1', keys: { k1: encryptionKey } };
  const store = new PostgresStore({ connectionString, encryption });
  let tenantId;
  function legacyPe1(value) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', encryptionKey, iv);
    cipher.setAAD(Buffer.from('k1'));
    const body = Buffer.concat([cipher.update(Buffer.from(value)), cipher.final()]);
    return `\u0001pe1:k1:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64')}`;
  }
  try {
    await store.migrate();
    const tenant = await store.createTenant({ name: 'postgres vault context' });
    tenantId = tenant.id;
    const project = await store.createProject({ tenantId, name: 'vault context project' });
    const apiKey = await store.createApiKey({ tenantId, projectId: project.id, name: 'vault context key' });
    const draft = await store.saveDraft({ apiKey: apiKey.secret, from: 'sender@local.test', to: [], subject: 'context', text: 'legacy body', html: 'separate field' });
    await Promise.all([
      store.saveTemplate({ apiKey: apiKey.secret, name: 'shared-name', subject: 'first', text: 'first template' }),
      store.saveTemplate({ apiKey: apiKey.secret, name: 'shared-name', subject: 'second', text: 'second template' }),
    ]);
    assert.ok(['first template', 'second template'].includes((await store.renderTemplate({ apiKey: apiKey.secret, name: 'shared-name' })).text));
    await store.pool.query('UPDATE postry_drafts SET text_body=$1 WHERE id=$2', [legacyPe1('legacy body'), draft.id]);
    assert.ok((await store.reencrypt()).rows >= 1);
    assert.equal((await store.getDraft({ apiKey: apiKey.secret, id: draft.id })).text, 'legacy body');
    await store.pool.query('UPDATE postry_drafts SET html_body=text_body WHERE id=$1', [draft.id]);
    await assert.rejects(store.getDraft({ apiKey: apiKey.secret, id: draft.id }));
  } finally {
    if (tenantId) await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    await store.close();
  }
});
