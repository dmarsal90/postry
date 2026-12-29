// PostgreSQL: forwarding addresses, their confirmation and the queue of mail waiting to be passed on.
import { randomUUID } from 'node:crypto';
import type { PoolClient } from 'pg';
import { httpError } from '../rules.js';
import { codeDigest, codeMatches, composeAutomaticForward, confirmation, CONFIRM_MS, CONFIRMATIONS_PER_DAY, destinationOf, localDestination, MAX_ATTEMPTS, MAX_CODE_ATTEMPTS, MAX_PER_HOUR, MAX_PER_MAILBOX, newCode } from '../forwarding-rules.js';
import { encryptionContext } from '../vault.js';
import type { ById, Keyed } from '../../types/common.js';
import { assertRoom, deleteOne, requireOwner, timestamp, transaction, type Owner } from './context.js';
import { resolveRecipient } from './routing.js';
import { sendFrom } from './messages.js';
import type { PostgresStore } from '../postgres-store.js';

const VIEW = 'id,mailbox_id AS "mailboxId",address,confirmed_at AS "confirmedAt",created_at AS "createdAt"';
const view = ({ confirmedAt, ...row }: any) => ({ ...row, confirmed: confirmedAt !== null });

export async function createForwarding(store: PostgresStore, { apiKey, mailboxId, address }: Keyed & { mailboxId: string; address: string }) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const destination = destinationOf(address);
  const code = newCode();
  const id = randomUUID();
  const mailbox = await transaction(store, async (client) => {
    const { rows: [found] } = await client.query('SELECT address FROM postry_mailboxes WHERE id=$1 AND tenant_id=$2 AND project_id=$3 FOR UPDATE', [String(mailboxId), owner.tenantId, owner.projectId]);
    if (!found) throw httpError('mailbox not found', 404);
    if (await resolveRecipient(client, destination)) throw localDestination();
    // An unconfirmed request is replaced, so a lost code can be asked for again.
    await client.query('DELETE FROM postry_forwardings WHERE mailbox_id=$1 AND address=$2 AND confirmed_at IS NULL', [mailboxId, destination]);
    if ((await client.query('SELECT 1 FROM postry_forwardings WHERE mailbox_id=$1 AND address=$2', [mailboxId, destination])).rowCount) throw httpError('the mailbox already forwards to this address', 409);
    if ((await client.query('SELECT count(*)::integer AS count FROM postry_forwardings WHERE mailbox_id=$1', [mailboxId])).rows[0].count >= MAX_PER_MAILBOX) throw httpError('forwarding limit reached for this mailbox', 429);
    await assertRoom(store, client, 'postry_forwardings', 'forwardings', owner);
    await client.query('INSERT INTO postry_forwardings(id,tenant_id,project_id,mailbox_id,address,code_digest,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)',
      [id, owner.tenantId, owner.projectId, mailboxId, destination, codeDigest(code), new Date(Date.now() + CONFIRM_MS).toISOString()]);
    return found.address as string;
  });
  try { await sendConfirmation(store, owner, mailbox, destination, code); }
  catch (error) {
    await store.pool.query('DELETE FROM postry_forwardings WHERE id=$1', [id]);
    throw error;
  }
  return { id, mailboxId, address: destination, confirmed: false };
}

async function sendConfirmation(store: PostgresStore, owner: Owner, mailbox: string, destination: string, code: string): Promise<void> {
  const day = timestamp().slice(0, 10);
  for (let attempt = 1; attempt <= CONFIRMATIONS_PER_DAY; attempt += 1) {
    try { await sendFrom(store, owner, confirmation(mailbox, destination, code, attempt, day)); return; }
    catch (error: any) { if (error.statusCode !== 409) throw error; }
  }
  throw httpError('this address has already been asked today', 429);
}

export async function confirmForwarding(store: PostgresStore, { apiKey, id, code }: ById & { code: string }) {
  const owner = await requireOwner(store, apiKey, 'manage');
  const outcome = await transaction(store, async (client) => {
    const { rows: [row] } = await client.query(`SELECT code_digest,attempts,expires_at<=clock_timestamp() AS expired FROM postry_forwardings
      WHERE id=$1 AND tenant_id=$2 AND project_id=$3 AND confirmed_at IS NULL FOR UPDATE`, [String(id), owner.tenantId, owner.projectId]);
    if (!row) return 'missing';
    if (row.attempts >= MAX_CODE_ATTEMPTS || row.expired) return 'dead';
    // Returned rather than thrown, so that the failed attempt stays counted.
    if (!codeMatches(code, row.code_digest)) { await client.query('UPDATE postry_forwardings SET attempts=attempts+1 WHERE id=$1', [String(id)]); return 'wrong'; }
    await client.query('UPDATE postry_forwardings SET confirmed_at=clock_timestamp(),code_digest=NULL WHERE id=$1', [String(id)]);
    return 'ok';
  });
  if (outcome === 'missing') throw httpError('forwarding not found', 404);
  if (outcome === 'dead') throw httpError('the code has expired or was tried too often; create the forwarding again', 429);
  if (outcome === 'wrong') throw httpError('the code is wrong');
  return { id: String(id), confirmed: true };
}

export async function listForwardings(store: PostgresStore, { apiKey }: Keyed = {}) {
  const owner = await requireOwner(store, apiKey, 'read');
  const { rows } = await store.pool.query(`SELECT ${VIEW} FROM postry_forwardings WHERE tenant_id=$1 AND project_id=$2 ORDER BY created_at,id`, [owner.tenantId, owner.projectId]);
  return rows.map(view);
}

export async function deleteForwarding(store: PostgresStore, { apiKey, id }: ById) {
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM postry_forwardings WHERE tenant_id=$1 AND project_id=$2 AND id=$3', id, 'forwarding');
}

// Inside the transaction that stores the message. Bounces (no envelope sender) and held mail are never passed on.
export async function queueForwards(client: PoolClient, { tenantId, projectId }: Owner, mailboxId: string, inboundId: string, envelopeFrom: string | null, status: string): Promise<void> {
  if (!envelopeFrom || status === 'quarantined') return;
  await client.query(`INSERT INTO postry_forward_jobs(inbound_id,forwarding_id,tenant_id,project_id)
    SELECT $1,f.id,f.tenant_id,f.project_id FROM postry_forwardings f WHERE f.tenant_id=$2 AND f.project_id=$3 AND f.mailbox_id=$4 AND f.confirmed_at IS NOT NULL
      AND (SELECT count(*) FROM postry_forward_jobs j WHERE j.forwarding_id=f.id AND j.created_at>clock_timestamp()-interval '1 hour')<$5`,
  [inboundId, tenantId, projectId, mailboxId, MAX_PER_HOUR]);
}

export async function forwardPending(store: PostgresStore, { limit = 20 }: { limit?: number } = {}): Promise<number> {
  const { rows: jobs } = await store.pool.query(`SELECT j.inbound_id,j.forwarding_id,j.tenant_id AS "tenantId",j.project_id AS "projectId",j.attempts,f.address,m.address AS mailbox,i.raw_mime,i.status
    FROM postry_forward_jobs j JOIN postry_forwardings f ON f.id=j.forwarding_id JOIN postry_inbound_messages i ON i.id=j.inbound_id JOIN postry_mailboxes m ON m.id=i.mailbox_id
    WHERE j.state='pending' AND j.available_at<=clock_timestamp() ORDER BY j.created_at,j.inbound_id LIMIT $1`, [limit]);
  let sent = 0;
  for (const job of jobs) {
    const owner: Owner = { tenantId: job.tenantId, projectId: job.projectId, restrictions: {} };
    const finish = (state: string, attempts: number) => store.pool.query(`UPDATE postry_forward_jobs SET state=$1,attempts=$2::integer,available_at=clock_timestamp()+($2::integer * interval '1 minute')
      WHERE inbound_id=$3 AND forwarding_id=$4 AND state='pending'`, [state, attempts, job.inbound_id, job.forwarding_id]);
    try {
      const raw = store.vault.openBytes(job.raw_mime, encryptionContext('inbound_messages', job.inbound_id, 'raw_mime', job.tenantId, job.projectId));
      const message = await composeAutomaticForward({ raw, status: job.status, mailboxAddress: job.mailbox }, job.address, `fwd:${job.inbound_id}:${job.forwarding_id}`);
      // The idempotency key makes a second worker on the same job harmless.
      if (message) { await sendFrom(store, owner, message); sent += 1; }
      await finish(message ? 'done' : 'skipped', job.attempts);
    } catch {
      const attempts = job.attempts + 1;
      await finish(attempts >= MAX_ATTEMPTS ? 'failed' : 'pending', attempts);
      if (attempts >= MAX_ATTEMPTS) {
        const event = { id: randomUUID(), type: 'forwarding.failed', createdAt: timestamp(), data: { forwardingId: job.forwarding_id, inboundId: job.inbound_id } };
        await store.pool.query('INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload) VALUES($1,$2,$3,$4,$5::jsonb)', [event.id, job.tenantId, job.projectId, event.type, JSON.stringify(event)]);
      }
    }
  }
  return sent;
}
