// PostgreSQL: SMTP delivery, its outcome and delivery reports.
import { createHash, randomUUID } from 'node:crypto';
import type { PoolClient, Queryable } from 'pg';
import { attemptDelivery, deliveryRetryDelay, retriesExhausted, finalStatus, validateResolution, recipientCounts, statusAfterReport, messageReference, matchesReference, DSN_OUTCOMES } from '../delivery.js';
import { recipientsOf, httpError } from '../rules.js';
import type { ClaimOptions, ResolveInput } from '../../types/common.js';
import type { DeliveryOutcome, StatusRow } from '../delivery.js';
import type { DeliveryStatusReport } from '../dsn.js';
import type { PolicyCache } from '../mta-sts.js';
import type { ClaimedJob } from './context.js';
import { timestamp, requireOwner, recordEvent } from './context.js';
import { connectionDelivery } from '../connections.js';
import { environment } from './connections.js';
import { suppress, suppressedAmong } from './suppressions.js';
import type { PostgresStore } from '../postgres-store.js';

// Public DNS data, shared by every tenant.
function policyCache(store: PostgresStore): PolicyCache {
  return {
    load: async (domain) => {
      const { rows: [row] } = await store.pool.query('SELECT policy_id,mode,mx_json,max_age,fetched_at FROM postry_mta_sts_policies WHERE domain=$1', [domain]);
      return row ? { id: row.policy_id, mode: row.mode, mx: JSON.parse(row.mx_json), maxAge: Number(row.max_age), fetchedAt: Number(row.fetched_at) } : null;
    },
    save: (domain, { id, mode, mx, maxAge, fetchedAt }) => store.pool.query(`INSERT INTO postry_mta_sts_policies(domain,policy_id,mode,mx_json,max_age,fetched_at) VALUES ($1,$2,$3,$4,$5,$6)
      ON CONFLICT (domain) DO UPDATE SET policy_id=$2,mode=$3,mx_json=$4,max_age=$5,fetched_at=$6`, [domain, id, mode, JSON.stringify(mx), maxAge, fetchedAt]),
  };
}

export async function deliverNext(store: PostgresStore, options: ClaimOptions = {}) {
  if (!store.smtpTransport && !store.providerSending) throw new Error('smtpTransport or providerSending must be configured to deliver PostgreSQL jobs');
  const job = await store.claimMessage(options);
  if (!job) return null;
  return store.deliverClaimed(job);
}

export async function deliverClaimed(store: PostgresStore, job: ClaimedJob) {
  // Without SMTP, only mail for a connected account leaves; the rest is captured as usual.
  if (!job.message.via && !store.smtpTransport) {
    const done = await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
    return { id: job.payload.messageId, status: done ? 'captured_local' : 'lease_lost' };
  }
  let heartbeatError: Error | null = null;
  const leaseMs = job.leaseMs ?? 30_000;
  const heartbeat = setInterval(() => {
    store.pool.query(`UPDATE postry_jobs SET lease_expires_at=clock_timestamp()+($1 * interval '1 millisecond')
      WHERE id=$2 AND tenant_id=$3 AND project_id=$4 AND status='processing' AND lease_owner=$5`,
    [leaseMs, job.id, job.tenant_id, job.project_id, job.workerId]).catch((error) => { heartbeatError = error; });
  }, Math.max(50, Math.floor(leaseMs / 3)));
  heartbeat.unref?.();
  try {
    return await deliverClaimedWithLease(store, { ...job, leaseHeartbeatError: () => heartbeatError });
  } finally { clearInterval(heartbeat); }
}

export async function dsnKey(store: PostgresStore): Promise<Buffer> {
  store.dsnSecret ??= (await store.pool.query("SELECT value FROM postry_instance_secrets WHERE name='dsn'")).rows[0].value;
  return store.dsnSecret!;
}

export async function applyDsn(store: PostgresStore, client: PoolClient, report: DeliveryStatusReport | null, tenantId: string, projectId: string): Promise<void> {
  if (!report || !matchesReference(await dsnKey(store), report)) return;
  const scope = [tenantId, projectId, report.messageId];
  const known = await client.query(`SELECT 1 FROM postry_delivery_recipients WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND lower(recipient)=$4 FOR UPDATE`,
    [...scope, report.recipient]);
  const outcome = DSN_OUTCOMES[report.action];
  if (!known.rowCount || !outcome) return;
  const inserted = await client.query(`INSERT INTO postry_dsn_reports(report_hash,tenant_id,project_id,message_id,recipient,action)
    VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
  [createHash('sha256').update(JSON.stringify([tenantId, projectId, report])).digest('hex'), ...scope, report.recipient, report.action]);
  if (!inserted.rowCount) return;
  if (report.action === 'failed' && report.status?.startsWith('5.1.')) await suppress(client, { tenantId, projectId }, report.recipient, 'hard_bounce');
  if (outcome.recipient) {
    await client.query(`UPDATE postry_delivery_recipients SET status=$5,response_code=$6,updated_at=clock_timestamp()
      WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND lower(recipient)=$4`, [...scope, report.recipient, outcome.recipient, report.responseCode]);
    const status = statusAfterReport(report.action, await recipientRows(store, client, scope));
    if (status) await client.query('UPDATE postry_messages SET status=$4 WHERE tenant_id=$1 AND project_id=$2 AND id=$3', [...scope, status]);
  }
  const id = randomUUID();
  const data = { messageId: report.messageId, recipient: report.recipient, responseCode: report.responseCode, dsnStatus: report.status };
  await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
    [id, ...scope, outcome.event, JSON.stringify({ id, type: outcome.event, createdAt: timestamp(), data })]);
}

export async function deliverClaimedWithLease(store: PostgresStore, job: ClaimedJob & { leaseHeartbeatError: () => Error | null }) {
  const { tenant_id: tenantId, project_id: projectId, messageId } = { ...job, messageId: job.payload.messageId };
  for (const recipient of recipientsOf(job.message)) {
    await store.pool.query(`INSERT INTO postry_delivery_recipients(tenant_id,project_id,message_id,recipient,status)
      VALUES($1,$2,$3,$4,'queued') ON CONFLICT(tenant_id,project_id,message_id,recipient) DO NOTHING`,
    [tenantId, projectId, messageId, recipient]);
  }
  const scope: [string, string, string] = [tenantId, projectId, messageId];
  const event = (type: string, data: Record<string, unknown>) => recordEvent(store, { tenantId, projectId, messageId, type, data: { messageId, ...data } });
  const setRecipient = (recipient: string, status: string, code: number | null = null, attempted = 1) => store.pool.query(`UPDATE postry_delivery_recipients
    SET status=$4,response_code=$5,attempts=attempts+$6,updated_at=clock_timestamp()
    WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND recipient=$7`, [...scope, status, code, attempted, recipient]);
  // A row still marked sending belongs to a worker that died mid-transmission: never resend it blindly.
  const interrupted = await store.pool.query(`UPDATE postry_delivery_recipients SET status='delivery_uncertain',updated_at=clock_timestamp()
    WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='sending'`, scope);
  if (interrupted.rowCount) await event('delivery.uncertain', { reason: 'worker_interrupted' });
  const pending = await store.pool.query(`SELECT recipient FROM postry_delivery_recipients
    WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='queued' ORDER BY recipient`, scope);
  // Suppressed after the message was submitted: never contacted.
  const suppressed = new Set(await suppressedAmong(store.pool, { tenantId, projectId }, pending.rows.map((row) => row.recipient)));
  for (const recipient of suppressed) { await setRecipient(recipient, 'bounced', null, 0); await event('delivery.suppressed', { recipient }); }
  const recipients = pending.rows.map((row) => row.recipient).filter((recipient) => !suppressed.has(recipient));
  // Sending now would bounce the message for good over an outage: it goes back to the queue instead.
  if (job.message.attachments?.some((attachment: { unreachable?: boolean }) => attachment.unreachable)) {
    for (const recipient of recipients) {
      await setRecipient(recipient, 'queued', 451);
      await event('delivery.deferred', { recipient, responseCode: 451 });
    }
    return settleDelivery(store, job, scope, { accepted: [], errorCode: 'ATTACHMENT_STORE_UNREACHABLE',
      rejected: recipients.map((recipient) => ({ recipient, code: 451, permanent: false })), uncertain: [], hardBounces: [] });
  }
  const outcome = await attemptDelivery({
    transport: store.smtpTransport, message: job.message, policies: policyCache(store),
    ...(job.message.via ? await connectionDelivery(environment(store), { tenantId, projectId }, job.message.via) : {}),
    messageId, reference: messageReference(await dsnKey(store), messageId), recipients,
    markSending: async (list) => {
      if (job.leaseHeartbeatError?.()) throw Object.assign(new Error('SMTP delivery lease could not be renewed'), { code: 'LEASE_RENEWAL_FAILED' });
      for (const recipient of list) await setRecipient(recipient, 'sending', null, 0);
    },
    markAccepted: async (recipient) => { await setRecipient(recipient, 'accepted', 250); await event('delivery.accepted', { recipient, responseCode: 250 }); },
  });
  for (const item of outcome.rejected) {
    await setRecipient(item.recipient, item.permanent ? 'bounced' : 'queued', item.code);
    await event(item.permanent ? 'delivery.bounced' : 'delivery.deferred', { recipient: item.recipient, responseCode: item.code });
  }
  for (const recipient of outcome.uncertain) {
    await setRecipient(recipient, 'delivery_uncertain');
    await event('delivery.uncertain', { recipient });
  }
  for (const recipient of outcome.hardBounces) await suppress(store.pool, { tenantId, projectId }, recipient, 'hard_bounce');
  return settleDelivery(store, job, scope, outcome);
}

export async function recipientRows(store: PostgresStore, client: Queryable, scope: string[]): Promise<StatusRow[]> {
  const { rows } = await client.query('SELECT status,count(*)::integer AS count FROM postry_delivery_recipients WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 GROUP BY status', scope);
  return rows;
}

export async function settleDelivery(store: PostgresStore, job: ClaimedJob, scope: [string, string, string], { accepted, rejected, errorCode, retryAfterMs = 0 }: DeliveryOutcome) {
  const [tenantId, projectId, messageId] = scope;
  const result = (status: string) => ({ id: messageId, status, accepted, rejected, ...(errorCode ? { errorCode } : {}) });
  const client = await store.pool.connect();
  try {
    await client.query('BEGIN');
    const owned = await client.query(`SELECT created_at AS "createdAt",attempts FROM postry_jobs WHERE id=$1 AND tenant_id=$2 AND project_id=$3
      AND status='processing' AND lease_owner=$4 AND lease_expires_at>clock_timestamp() FOR UPDATE`, [job.id, tenantId, projectId, job.workerId]);
    if (!owned.rowCount) { await client.query('ROLLBACK'); return result('lease_lost'); }
    let counts = recipientCounts(await recipientRows(store, client, scope));
    if (counts.queued) {
      const exhausted = retriesExhausted({ attempts: job.attempts, createdAt: owned.rows[0].createdAt,
        maxAttempts: store.smtpTransport?.maxAttempts ?? store.maxAttempts, retryWindowMs: store.retryWindowMs });
      if (!exhausted) {
        await client.query(`UPDATE postry_jobs SET status='queued',available_at=clock_timestamp()+($2 * interval '1 millisecond'),
          lease_owner=NULL,lease_expires_at=NULL,last_error_code='smtp_delivery_failure' WHERE id=$1`, [job.id, Math.round(Math.max(retryAfterMs, deliveryRetryDelay(store.smtpTransport ?? {}, job.attempts)))]);
        await client.query("UPDATE postry_messages SET status='queued' WHERE tenant_id=$1 AND project_id=$2 AND id=$3", scope);
        await client.query('COMMIT');
        return result('queued');
      }
      await client.query(`UPDATE postry_delivery_recipients SET status='bounced',updated_at=clock_timestamp()
        WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='queued'`, scope);
      counts = recipientCounts(await recipientRows(store, client, scope));
    }
    const status = finalStatus(counts);
    const jobStatus = status === 'delivery_uncertain' ? 'delivery_uncertain' : counts.accepted ? 'completed' : 'failed';
    await client.query(`UPDATE postry_jobs SET status=$2,completed_at=clock_timestamp(),lease_owner=NULL,lease_expires_at=NULL,last_error_code=$3 WHERE id=$1`,
      [job.id, jobStatus, jobStatus === 'completed' ? null : `smtp_${jobStatus === 'failed' ? 'permanent_failure' : 'delivery_uncertain'}`]);
    await client.query('UPDATE postry_messages SET status=$4 WHERE tenant_id=$1 AND project_id=$2 AND id=$3', [...scope, status]);
    const stored = { id: randomUUID(), type: `message.${status}`, createdAt: timestamp(), data: { messageId, status, ...(errorCode ? { code: errorCode } : {}) } };
    await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
      [stored.id, tenantId, projectId, messageId, stored.type, JSON.stringify(stored)]);
    await client.query('COMMIT');
    return result(status);
  } catch (error: any) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}

// Operator decision for a delivery whose outcome the peer never confirmed.
export async function resolveDelivery(store: PostgresStore, { apiKey, id, action }: Partial<ResolveInput> = {}) {
  const owner = await requireOwner(store, apiKey, 'send');
  const target = validateResolution(action);
  const scope = [owner.tenantId, owner.projectId, String(id)];
  const client = await store.pool.connect();
  try {
    await client.query('BEGIN');
    const message = await client.query('SELECT status FROM postry_messages WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3 FOR UPDATE', scope);
    if (!message.rowCount) throw httpError('message not found', 404);
    if (message.rows[0].status !== 'delivery_uncertain') throw httpError('message has no uncertain delivery', 409);
    await client.query(`UPDATE postry_delivery_recipients SET status=$4,updated_at=clock_timestamp()
      WHERE tenant_id=$1 AND project_id=$2 AND message_id=$3 AND status='delivery_uncertain'`, [...scope, target]);
    const status = action === 'retry' ? 'queued' : finalStatus(recipientCounts(await recipientRows(store, client, scope)));
    await client.query(action === 'retry'
      ? `UPDATE postry_jobs SET status='queued',attempts=0,created_at=clock_timestamp(),available_at=clock_timestamp(),completed_at=NULL,last_error_code=NULL
        WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId'=$3`
      : `UPDATE postry_jobs SET status='completed',completed_at=clock_timestamp(),last_error_code=NULL WHERE tenant_id=$1 AND project_id=$2 AND payload->>'messageId'=$3`, scope);
    await client.query('UPDATE postry_messages SET status=$4 WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', [...scope, status]);
    const stored = { id: randomUUID(), type: 'delivery.resolved', createdAt: timestamp(), data: { messageId: scope[2], action, status } };
    await client.query('INSERT INTO postry_events(id,tenant_id,project_id,message_id,event_type,payload) VALUES($1,$2,$3,$4,$5,$6::jsonb)',
      [stored.id, owner.tenantId, owner.projectId, scope[2], stored.type, JSON.stringify(stored)]);
    await client.query('COMMIT');
    return { id: scope[2], status };
  } catch (error: any) {
    await client.query('ROLLBACK');
    throw error;
  } finally { client.release(); }
}
