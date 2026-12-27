// V3: a hard kill during transmission and several processes sharing one queue.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { fixture, message, resolverFor, sink, wait } from '../../v2/tests/helpers.mjs';

const root = new URL('../../../src/', import.meta.url).href;
const child = (code) => spawn(process.execPath, ['--input-type=module', '-e', code], { stdio: ['ignore', 'pipe', 'inherit'] });
const output = (proc) => new Promise((resolve, reject) => {
  let text = '';
  proc.stdout.on('data', (chunk) => { text += chunk; });
  proc.once('exit', (status) => (status === 0 ? resolve(text) : reject(new Error(`child exited ${status}`))));
});

test('SIGKILL between DATA and the reply leaves the message uncertain, never resent', async (t) => {
  const smtp = await sink(t, { delayMs: 60_000 });
  const transport = { host: '127.0.0.1', port: smtp.port };
  const { mail, key, dataDir } = await fixture(t, { smtpTransport: transport });
  const sent = mail.send(message(key.secret));
  const worker = child(`const { Postry } = await import('${root}index.js');
    const mail = await Postry.create({ dataDir: ${JSON.stringify(dataDir)}, smtpTransport: ${JSON.stringify(transport)} });
    await mail.deliverNext({ leaseMs: 1000 });`);
  t.after(() => worker.kill('SIGKILL'));
  for (let i = 0; i < 200 && !smtp.received.length; i += 1) await wait(50);
  assert.equal(smtp.received.length, 1);
  worker.kill('SIGKILL');
  await wait(1500);
  const restarted = await Postry.create({ dataDir, smtpTransport: transport });
  t.after(() => restarted.close());
  await restarted.deliverNext();
  assert.equal(restarted.listMessages({ apiKey: key.secret }).find((item) => item.id === sent.id).status, 'delivery_uncertain');
  assert.equal(smtp.received.length, 1);
  assert.equal(await restarted.deliverNext(), null);
});

test('sqlite: processes sharing one database capture each job exactly once', async (t) => {
  const { mail, key, dataDir } = await fixture(t);
  for (let i = 0; i < 150; i += 1) mail.send(message(key.secret, { subject: `n${i}` }));
  const workers = [0, 1, 2].map(() => child(`const { Postry } = await import('${root}index.js');
    const mail = await Postry.create({ dataDir: ${JSON.stringify(dataDir)} });
    let done = 0; while (mail.processNext()) done += 1; console.log(done); await mail.close();`));
  const counts = (await Promise.all(workers.map(output))).map(Number);
  assert.equal(counts.reduce((sum, count) => sum + count, 0), 150, counts.join());
  assert.equal(mail.db.prepare('SELECT count(*) AS n FROM local_captures').get().n, 150);
});

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
test('postgres: independent workers claim each job exactly once', { skip: connectionString ? false : 'no PostgreSQL' }, async (t) => {
  const txt = new Map();
  const stores = [0, 1, 2].map(() => new PostgresStore({ connectionString, domainResolver: resolverFor(txt) }));
  const [first] = stores;
  await first.migrate();
  await first.pool.query('TRUNCATE postry_tenants CASCADE');
  t.after(() => Promise.all(stores.map((store) => store.close())));
  const tenant = await first.createTenant({ name: 'a' });
  const project = await first.createProject({ tenantId: tenant.id, name: 'a' });
  const key = await first.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'a' });
  const created = await first.createDomain({ apiKey: key.secret, domain: 'a.test' });
  txt.set(created.verificationRecord.name, created.verificationRecord.value);
  await first.verifyDomain({ apiKey: key.secret, domain: 'a.test' });
  for (let i = 0; i < 90; i += 1) await first.send(message(key.secret, { subject: `n${i}` }));
  const claimed = [];
  await Promise.all(stores.map(async (store) => {
    for (;;) {
      const job = await store.claimMessage();
      if (!job) return;
      claimed.push(job.id);
      assert.equal(await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId }), true);
    }
  }));
  assert.deepEqual([claimed.length, new Set(claimed).size], [90, 90]);
});
