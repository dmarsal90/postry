import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { PostgresStore } from '../../../src/postgres-store.js';
import { message, resolverFor, sink, wait } from './helpers.mjs';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const options = { skip: connectionString ? false : 'POSTRY_TEST_POSTGRES_URL not set' };

async function setup(t, extra = {}) {
  const txt = new Map();
  const store = new PostgresStore({ connectionString, domainResolver: resolverFor(txt), ...extra });
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  await store.pool.query('TRUNCATE postry_mailbox_addresses');
  t.after(() => store.close());
  const account = async (label) => {
    const tenant = await store.createTenant({ name: label });
    const project = await store.createProject({ tenantId: tenant.id, name: label });
    const key = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: label });
    return { tenant, project, key };
  };
  const prove = async (key, domain) => {
    const created = await store.createDomain({ apiKey: key.secret, domain });
    txt.set(created.verificationRecord.name, created.verificationRecord.value);
    await store.verifyDomain({ apiKey: key.secret, domain });
  };
  const a = await account('a');
  await prove(a.key, 'a.test');
  return { store, account, prove, ...a };
}
const count = async (store, sql) => (await store.pool.query(sql)).rows[0].n;

test('V2-001 PostgreSQL: an unproven registration cannot lock out the owner', options, async (t) => {
  const { store, account, prove, key } = await setup(t);
  const squatter = await account('s');
  await store.createDomain({ apiKey: squatter.key.secret, domain: 'victim.test' });
  await assert.doesNotReject(prove(key, 'victim.test'));
});

test('control PostgreSQL: foreign domain and revoked key are refused', options, async (t) => {
  const { store, account, tenant, project, key } = await setup(t);
  const other = await account('b');
  await assert.rejects(store.send(message(other.key.secret)), /not been verified/);
  await store.revokeApiKey({ tenantId: tenant.id, projectId: project.id, keyId: key.id });
  await assert.rejects(store.send(message(key.secret)), /unauthorized/);
});

test('POSTRY-007 PostgreSQL: a delivery slower than its lease is sent once', options, async (t) => {
  const smtp = await sink(t, { delayMs: 900 });
  const { store, key } = await setup(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  await store.send(message(key.secret));
  const first = store.deliverNext({ leaseMs: 200 });
  await wait(400);
  const second = store.deliverNext({ leaseMs: 5000 });
  await Promise.allSettled([first, second]);
  assert.equal(smtp.received.length, 1, `${smtp.received.length} copies`);
});

test('V2-008 PostgreSQL: a job that cannot be encoded stops after maxAttempts', options, async (t) => {
  const smtp = await sink(t);
  const { store, key } = await setup(t, { maxAttempts: 2, smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  await store.send(message(key.secret, { subject: 'x'.repeat(998) }));
  for (let i = 0; i < 5; i += 1) { try { await store.deliverNext({ leaseMs: 100 }); } catch {} await wait(150); }
  const attempts = await count(store, 'SELECT max(attempts) AS n FROM postry_jobs');
  assert.ok(attempts <= 2, `claimed ${attempts} times with maxAttempts=2 and still not failed`);
});

test('POSTRY-023 PostgreSQL: the queue cap holds under 40 concurrent sends', options, async (t) => {
  const { store, key } = await setup(t, { maxPendingJobs: 5 });
  const results = await Promise.allSettled(Array.from({ length: 40 }, () => store.send(message(key.secret))));
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 5);
});

test('control PostgreSQL: 30 concurrent sends with one idempotency key create one message', options, async (t) => {
  const { store, key } = await setup(t);
  const results = await Promise.allSettled(Array.from({ length: 30 }, () => store.send(message(key.secret, { idempotencyKey: 'k' }))));
  assert.equal(await count(store, 'SELECT count(*)::int AS n FROM postry_messages'), 1);
  assert.equal(results.filter((r) => r.status === 'rejected').length, 0, results.find((r) => r.status === 'rejected')?.reason.message);
});

test('V2-015 PostgreSQL: sendDraft reuses an idempotency key like send() and SQLite do', options, async (t) => {
  const { store, key } = await setup(t);
  const input = message(key.secret);
  const first = await store.send({ ...input, idempotencyKey: 'k' });
  const draft = await store.saveDraft(input);
  const second = await store.sendDraft({ apiKey: key.secret, id: draft.id, idempotencyKey: 'k' });
  assert.equal(second.id, first.id);
});

// Run in a child so that an unhandled 'error' event is observed as a crash instead of hanging this file.
function child(body) {
  const script = `
    import { PostgresStore } from ${JSON.stringify(new URL('../../../src/postgres-store.js', import.meta.url).href)};
    import pg from ${JSON.stringify(import.meta.resolve('pg'))};
    const store = new PostgresStore({ connectionString: ${JSON.stringify(connectionString)} });
    await store.migrate();
    const admin = new pg.Pool({ connectionString: ${JSON.stringify(connectionString)}, application_name: 'killer' });
    ${body}
    console.log('survived');
    process.exit(0);`;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 60_000 });
  return { ok: result.status === 0, detail: `exit ${result.status}: ${result.stderr.split('\n').filter((line) => /error/i.test(line)).slice(0, 3).join(' | ')}` };
}

test('V2-017 PostgreSQL: losing a checked-out connection does not crash the process', options, async (t) => {
  await setup(t);
  const result = child(`
    const client = await store.pool.connect();
    await client.query('BEGIN');
    const pid = (await client.query('SELECT pg_backend_pid() AS p')).rows[0].p;
    await admin.query('SELECT pg_terminate_backend($1)', [pid]);
    await new Promise((r) => setTimeout(r, 500));`);
  assert.ok(result.ok, result.detail);
});

test('V2-017 PostgreSQL: backends killed during concurrent sends do not crash or leave partial messages', options, async (t) => {
  const { store, key } = await setup(t, { maxPendingJobs: 5000 });
  const result = child(`
    let running = true;
    const killer = (async () => { while (running) {
      await admin.query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name='postry-store' AND state='idle in transaction'");
      await new Promise((r) => setTimeout(r, 1)); } })();
    for (let i = 0; i < 30; i += 1) await Promise.allSettled(Array.from({ length: 10 }, () => store.send(${JSON.stringify(message(key.secret))})));
    running = false; await killer;`);
  assert.equal(await count(store, `SELECT count(*)::int AS n FROM postry_messages m WHERE NOT EXISTS (SELECT 1 FROM postry_jobs j WHERE j.payload->>'messageId'=m.id::text)`), 0);
  assert.ok(result.ok, result.detail);
});
