// Local throughput on loopback, both backends. Indicative only: one machine, no network, no real MX.
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir, cpus } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';

const N = Number(process.env.PERF_N ?? 1000);
const rate = async (work) => { const start = performance.now(); await work(); return Math.round(N / ((performance.now() - start) / 1000)); };
const message = (apiKey, n) => ({ apiKey, from: 'x@local.test', to: ['r@local.test'], subject: `s${n}`, text: 'body '.repeat(200), idempotencyKey: `i${n}` });
const result = { messages: N, node: process.version, cpu: cpus()[0].model, cores: cpus().length };

const dataDir = await mkdtemp(join(tmpdir(), 'postry-perf-'));
const mail = await Postry.create({ dataDir, queue: { maxPendingJobs: N + 1 } });
const tenant = mail.createTenant({ id: 'local', name: 't' });
const project = mail.createProject({ tenantId: tenant.id, name: 'p' });
const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' }).secret;
mail.createDomain({ apiKey: key, domain: 'local.test' });
result.sqlite = {
  sendPerSecond: await rate(() => { for (let n = 0; n < N; n += 1) mail.send(message(key, n)); }),
  processPerSecond: await rate(() => { while (mail.processNext()) { /* drain */ } }),
};
await mail.close();
await rm(dataDir, { recursive: true, force: true });

if (process.env.POSTRY_TEST_POSTGRES_URL) {
  const store = new PostgresStore({ connectionString: process.env.POSTRY_TEST_POSTGRES_URL, maxPendingJobs: N + 1 });
  await store.migrate();
  const t = await store.createTenant({ name: 't' });
  const p = await store.createProject({ tenantId: t.id, name: 'p' });
  const pgKey = (await store.createApiKey({ tenantId: t.id, projectId: p.id, name: 'k' })).secret;
  const domain = await store.createDomain({ apiKey: pgKey, domain: 'local.test' });
  if (!domain.verified) await store.verifyDomain({ apiKey: pgKey, domain: 'local.test', resolver: { resolveTxt: async () => [[domain.verificationRecord.value]] } });
  result.postgres = {
    sendPerSecond: await rate(async () => { for (let n = 0; n < N; n += 1) await store.send(message(pgKey, n)); }),
    processPerSecond: await rate(async () => {
      let job;
      while ((job = await store.claimMessage())) await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
    }),
  };
  await store.close();
}
console.log(JSON.stringify(result, null, 2));
