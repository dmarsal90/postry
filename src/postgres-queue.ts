import { randomUUID } from 'node:crypto';
import { Pool, type PoolClient } from 'pg';

export interface Scope { tenantId: string; projectId: string }
export interface JobOwner extends Scope { jobId: string; workerId: string }
export interface QueueJob { id: string; tenant_id: string; project_id: string; payload: any; status?: string; attempts?: number; lease_expires_at?: Date }
export interface ClaimInput { workerId?: string; leaseMs?: number; onExhausted?: (client: PoolClient, job: QueueJob) => Promise<void> }

const requiredScope = ({ tenantId, projectId }: Scope): void => {
  if (typeof tenantId !== 'string' || !tenantId || typeof projectId !== 'string' || !projectId) {
    throw new TypeError('tenantId and projectId are required');
  }
};

export class PostgresQueue {
  pool: Pool;
  ownsPool: boolean;
  maxAttempts: number;

  constructor({ connectionString, pool, maxAttempts = 20 }: { connectionString?: string; pool?: Pool; maxAttempts?: number } = {}) {
    if (!pool && (typeof connectionString !== 'string' || !connectionString)) throw new TypeError('connectionString or pool is required');
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100) throw new RangeError('maxAttempts must be from 1 to 100');
    this.pool = pool ?? new Pool({ connectionString, max: 10, application_name: 'postry-queue' });
    this.ownsPool = !pool;
    this.maxAttempts = maxAttempts;
  }

  async migrate() {
    await this.pool.query(`CREATE TABLE IF NOT EXISTS postry_jobs (
      id UUID PRIMARY KEY,
      tenant_id TEXT NOT NULL,
      project_id TEXT NOT NULL,
      payload JSONB NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('queued','processing','completed','failed','delivery_uncertain','cancelled')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      available_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
      attempts INTEGER NOT NULL DEFAULT 0,
      lease_owner TEXT,
      lease_expires_at TIMESTAMPTZ,
      last_error_code TEXT,
      completed_at TIMESTAMPTZ
    );
    DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid='postry_jobs'::regclass AND conname='postry_jobs_status_check'
        AND pg_get_constraintdef(oid) NOT LIKE '%cancelled%') THEN
        ALTER TABLE postry_jobs DROP CONSTRAINT postry_jobs_status_check;
        ALTER TABLE postry_jobs ADD CONSTRAINT postry_jobs_status_check CHECK (status IN ('queued','processing','completed','failed','delivery_uncertain','cancelled'));
      END IF;
    END $$;
    CREATE INDEX IF NOT EXISTS postry_jobs_claim_idx ON postry_jobs(status,available_at,created_at);
    CREATE INDEX IF NOT EXISTS postry_jobs_scope_idx ON postry_jobs(tenant_id,project_id,status);`);
    return true;
  }

  async enqueue({ tenantId, projectId, payload, availableAt = new Date(), id = randomUUID() }: Scope & { payload: Record<string, unknown>; availableAt?: Date; id?: string }) {
    requiredScope({ tenantId, projectId });
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new TypeError('payload must be an object');
    if (!(availableAt instanceof Date) || Number.isNaN(availableAt.valueOf())) throw new TypeError('availableAt must be a valid Date');
    const result = await this.pool.query(`INSERT INTO postry_jobs(id,tenant_id,project_id,payload,status,available_at)
      VALUES($1,$2,$3,$4::jsonb,'queued',$5) RETURNING id,tenant_id,project_id,status,attempts,created_at,available_at`,
    [id, tenantId, projectId, JSON.stringify(payload), availableAt]);
    return result.rows[0];
  }

  async claim({ workerId = randomUUID(), leaseMs = 30_000, onExhausted }: ClaimInput = {}): Promise<(QueueJob & { workerId: string }) | null> {
    if (typeof workerId !== 'string' || !workerId || workerId.length > 200) throw new TypeError('workerId is invalid');
    if (!Number.isInteger(leaseMs) || leaseMs < 100 || leaseMs > 300_000) throw new RangeError('leaseMs must be from 100 to 300000');
    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      // Leases that expired on the last attempt belong to jobs that keep killing their worker.
      const exhausted = await client.query(`UPDATE postry_jobs SET status='failed',last_error_code='lease_expired',completed_at=clock_timestamp(),
        lease_owner=NULL,lease_expires_at=NULL WHERE id IN (SELECT id FROM postry_jobs WHERE status='processing' AND lease_expires_at<=clock_timestamp()
        AND attempts>=$1 FOR UPDATE SKIP LOCKED) RETURNING id,tenant_id,project_id,payload`, [this.maxAttempts]);
      if (onExhausted) for (const job of exhausted.rows) await onExhausted(client, job);
      const candidate = await client.query(`SELECT id FROM postry_jobs
        WHERE (status='queued' AND available_at<=clock_timestamp())
           OR (status='processing' AND lease_expires_at<=clock_timestamp())
        ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED`);
      if (!candidate.rowCount) {
        await client.query('COMMIT');
        return null;
      }
      const claimed = await client.query(`UPDATE postry_jobs SET status='processing',lease_owner=$1,
        lease_expires_at=clock_timestamp()+($2 * interval '1 millisecond'),attempts=attempts+1
        WHERE id=$3 RETURNING id,tenant_id,project_id,payload,status,attempts,lease_expires_at`,
      [workerId, leaseMs, candidate.rows[0].id]);
      await client.query('COMMIT');
      return { ...claimed.rows[0], workerId };
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally { client.release(); }
  }

  async complete({ tenantId, projectId, jobId, workerId }: JobOwner): Promise<boolean> {
    requiredScope({ tenantId, projectId });
    const result = await this.pool.query(`UPDATE postry_jobs SET status='completed',completed_at=clock_timestamp(),lease_owner=NULL,
      lease_expires_at=NULL,last_error_code=NULL WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND status='processing'
      AND lease_owner=$4 AND lease_expires_at>clock_timestamp()`, [jobId, tenantId, projectId, workerId]);
    return result.rowCount === 1;
  }

  async fail({ tenantId, projectId, jobId, workerId, errorCode = 'processing_failed', retryDelayMs = 1000 }: JobOwner & { errorCode?: string; retryDelayMs?: number }) {
    requiredScope({ tenantId, projectId });
    if (!/^[a-z0-9_]{1,50}$/.test(errorCode)) throw new TypeError('errorCode is invalid');
    if (!Number.isInteger(retryDelayMs) || retryDelayMs < 0 || retryDelayMs > 86_400_000) throw new RangeError('retryDelayMs is invalid');
    const result = await this.pool.query(`UPDATE postry_jobs SET
      status=CASE WHEN attempts >= $1 THEN 'failed' ELSE 'queued' END,
      available_at=clock_timestamp()+($2 * interval '1 millisecond'),last_error_code=$3,lease_owner=NULL,lease_expires_at=NULL,
      completed_at=CASE WHEN attempts >= $1 THEN clock_timestamp() ELSE NULL END
      WHERE id=$4 AND tenant_id=$5 AND project_id=$6 AND status='processing' AND lease_owner=$7
      AND lease_expires_at>clock_timestamp() RETURNING status,attempts`,
    [this.maxAttempts, retryDelayMs, errorCode, jobId, tenantId, projectId, workerId]);
    return result.rows[0] ?? null;
  }

  async stats({ tenantId, projectId }: Scope): Promise<Record<string, number>> {
    requiredScope({ tenantId, projectId });
    const result = await this.pool.query(`SELECT status,count(*)::integer AS count FROM postry_jobs
      WHERE tenant_id=$1 AND project_id=$2 GROUP BY status`, [tenantId, projectId]);
    return Object.fromEntries(result.rows.map((row) => [row.status, row.count]));
  }

  async close() {
    if (this.ownsPool) await this.pool.end();
  }
}
