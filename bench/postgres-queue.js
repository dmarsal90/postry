import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { PostgresStore } from '../src/postgres-store.js';

const connectionString = process.env.POSTRY_BENCH_POSTGRES_URL;
const count = Number(process.env.POSTRY_BENCH_COUNT ?? 100);
const workerCount = Number(process.env.POSTRY_BENCH_WORKERS ?? 4);
if (!connectionString) throw new Error('POSTRY_BENCH_POSTGRES_URL is required');
if (!Number.isInteger(count) || count < 1 || count > 10_000) throw new RangeError('POSTRY_BENCH_COUNT must be from 1 to 10000');
if (!Number.isInteger(workerCount) || workerCount < 1 || workerCount > 64) throw new RangeError('POSTRY_BENCH_WORKERS must be from 1 to 64');

const store = new PostgresStore({ connectionString, maxPendingJobs: count + 1 });
let tenantId;
try {
  await store.migrate();
  const server = await store.pool.query('SELECT current_setting(\'server_version\') AS version');
  const tenant = await store.createTenant({ name: `benchmark-${randomUUID()}` });
  tenantId = tenant.id;
  const project = await store.createProject({ tenantId, name: 'queue benchmark' });
  const key = await store.createApiKey({ tenantId, projectId: project.id, name: 'benchmark key' });
  const latencies = [];

  const enqueueStart = performance.now();
  for (let index = 0; index < count; index += 1) {
    const started = performance.now();
    await store.send({ apiKey: key.secret, from: 'bench@local.test', to: ['sink@local.test'], subject: `benchmark-${index}`,
      text: 'PostgreSQL queue benchmark', idempotencyKey: `bench-${index}` });
    latencies.push(performance.now() - started);
  }
  const enqueueMs = performance.now() - enqueueStart;

  let completed = 0;
  const drainStart = performance.now();
  await Promise.all(Array.from({ length: workerCount }, async (_, index) => {
    const workerId = `bench-worker-${index}`;
    while (completed < count) {
      const job = await store.claimMessage({ workerId, leaseMs: 30_000 });
      if (!job) {
        await new Promise((resolve) => setTimeout(resolve, 5));
        continue;
      }
      await store.completeMessage({ tenantId, projectId: project.id, jobId: job.id, workerId });
      completed += 1;
    }
  }));
  const drainMs = performance.now() - drainStart;
  latencies.sort((a, b) => a - b);
  const percentile = (p) => Number(latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))].toFixed(3));
  process.stdout.write(`${JSON.stringify({
    node: process.version,
    postgres: server.rows[0].version,
    jobs: count,
    workers: workerCount,
    enqueueMs: Number(enqueueMs.toFixed(2)),
    enqueueJobsPerSecond: Number((count * 1000 / enqueueMs).toFixed(2)),
    enqueueLatencyMs: { p50: percentile(0.50), p95: percentile(0.95) },
    drainMs: Number(drainMs.toFixed(2)),
    drainJobsPerSecond: Number((completed * 1000 / drainMs).toFixed(2)),
  }, null, 2)}\n`);
} finally {
  if (tenantId) {
    await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [tenantId]).catch(() => {});
    await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [tenantId]).catch(() => {});
  }
  await store.close();
}
