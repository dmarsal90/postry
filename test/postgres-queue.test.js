import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { PostgresQueue } from '../src/postgres-queue.js';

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
