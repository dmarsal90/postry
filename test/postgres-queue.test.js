import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PostgresQueue } from '../src/postgres-queue.js';
import { PostgresStore } from '../src/postgres-store.js';
import { PostryClient } from '../src/client.js';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;

test('PostgreSQL queue claims jobs across independent workers and enforces scope and leases', { skip: !connectionString }, async () => {
  const first = new PostgresQueue({ connectionString, maxAttempts: 2 });
  const second = new PostgresQueue({ connectionString, maxAttempts: 2 });
  const tenantId = `tenant-${randomUUID()}`;
  const projectId = `project-${randomUUID()}`;
  const otherProject = `project-${randomUUID()}`;
  try {
    await first.migrate();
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
    await first.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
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
      const apiSent = await client.send({ from: 'sender@local.test', to: ['reader@local.test'], subject: 'PG HTTP', text: 'http path' },
        { idempotencyKey: 'pg-http-1' });
      assert.equal(apiSent.status, 'queued');
      assert.ok((await client.listMessages()).data.some((message) => message.id === apiSent.id));
      const apiJob = await store.claimMessage({ workerId: 'postgres-api-worker', leaseMs: 1000 });
      assert.equal(apiJob.payload.messageId, apiSent.id);
      assert.equal(await store.completeMessage({ tenantId: tenant.id, projectId: project.id, jobId: apiJob.id, workerId: apiJob.workerId }), true);
    } finally { await api.close(); }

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
    await assert.rejects(store.createMailbox({ apiKey: otherKey.secret, address: mailboxAddress }), { code: '23505' });
  } finally {
    if (tenantId) {
      await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
      await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
    }
    await store.close();
  }
});
