// PostgreSQL: storage of provider connections.
import type { ConnectionOwner, ConnectionRepository, ConnectionRow, ImportedMessage } from '../connections.js';
import { httpError } from '../rules.js';
import { encryptionContext } from '../vault.js';
import { insertInbound, storedBytes } from './inbound-store.js';
import { requireOwner, transaction } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

const COLUMNS = 'id::text AS id,provider,account,status,scopes,secret,created_at AS "createdAt"';
const at = ({ tenantId, projectId }: ConnectionOwner, ...rest: unknown[]) => [tenantId, projectId, ...rest];
const row = (found: any): ConnectionRow | undefined => found && { ...found, createdAt: found.createdAt.toISOString() };

export function connectionRepository(store: PostgresStore): ConnectionRepository {
  const run = async (sql: string, params: unknown[]) => { await store.pool.query(sql, params); };
  return {
    owner: (apiKey, scope) => requireOwner(store, apiKey, scope),
    insert: (owner, { id, provider, secret, stateHash, expiresAt }) => run(`INSERT INTO postry_provider_connections(tenant_id,project_id,id,provider,status,scopes,secret,state_hash,expires_at)
      VALUES($1,$2,$3,$4,'pending','',$5,$6,$7)`, at(owner, id, provider, secret, stateHash, expiresAt)),
    claim: async (owner, stateHash, instant) => row((await store.pool.query(`UPDATE postry_provider_connections SET status='completing' WHERE tenant_id=$1 AND project_id=$2 AND state_hash=$3 AND status='pending' AND expires_at>$4
      RETURNING ${COLUMNS}`, at(owner, stateHash, instant))).rows[0]),
    activate: (owner, id, { provider, account, scopes, secret }) => transaction(store, async (client) => {
      await client.query('DELETE FROM postry_provider_connections WHERE tenant_id=$1 AND project_id=$2 AND provider=$3 AND account=$4 AND id::text<>$5', at(owner, provider, account, id));
      await client.query("UPDATE postry_provider_connections SET status='active',account=$3,scopes=$4,secret=$5,state_hash=NULL,expires_at=NULL WHERE tenant_id=$1 AND project_id=$2 AND id::text=$6", at(owner, account, scopes, secret, id));
    }),
    find: async (owner, id) => row((await store.pool.query(`SELECT ${COLUMNS} FROM postry_provider_connections WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3 AND status IN ('active','revoked')`, at(owner, id))).rows[0]),
    list: async (owner) => (await store.pool.query(`SELECT ${COLUMNS} FROM postry_provider_connections WHERE tenant_id=$1 AND project_id=$2 AND status IN ('active','revoked') ORDER BY created_at,id`, at(owner))).rows.map((found) => row(found)!),
    update: (owner, id, previous, { status, secret }) => run('UPDATE postry_provider_connections SET status=$4,secret=$5 WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3 AND secret=$6', at(owner, id, status, secret, previous)),
    remove: (owner, id) => run('DELETE FROM postry_provider_connections WHERE tenant_id=$1 AND project_id=$2 AND id::text=$3', at(owner, id)),
    removeExpired: (owner, instant) => run("DELETE FROM postry_provider_connections WHERE tenant_id=$1 AND project_id=$2 AND status IN ('pending','completing') AND expires_at<=$3", at(owner, instant)),
    hasMailbox: async (owner, mailboxId) => Boolean((await store.pool.query('SELECT 1 FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3', at(owner, mailboxId))).rowCount),
    importMessage: (owner, message) => importMessage(store, owner, message),
  };
}

const FULL = Symbol('mailbox full');

// The mark and the message are written together, so a crash leaves neither.
async function importMessage(store: PostgresStore, owner: ConnectionOwner, { mailboxId, sourceHash, raw, content, envelopeFrom, scan }: ImportedMessage): Promise<'imported' | 'duplicate' | 'full'> {
  const { tenantId, projectId } = owner;
  try {
    return await transaction(store, async (client) => {
      // Serializes the quota count with other deliveries to this project.
      await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', at(owner));
      if (!(await client.query('SELECT 1 FROM postry_mailboxes WHERE tenant_id=$1 AND project_id=$2 AND id=$3', at(owner, mailboxId))).rowCount) throw httpError('mailbox not found', 404);
      const marked = await client.query('INSERT INTO postry_imported_messages(tenant_id,project_id,mailbox_id,source_hash) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING', at(owner, mailboxId, sourceHash));
      if (!marked.rowCount) return 'duplicate';
      const sealed = store.vault.sealBytes(raw, encryptionContext('inbound_messages', mailboxId, 'raw_mime', tenantId, projectId)).length;
      if (await storedBytes(store, client, tenantId, projectId) + sealed > store.limits.storedBytes) throw FULL;
      await insertInbound(store, client, { ...content, tenantId, projectId, mailboxId, envelopeFrom, rawMime: raw, authResults: { source: 'imap' }, scan });
      return 'imported';
    });
  } catch (error) {
    if (error === FULL) return 'full';
    throw error;
  }
}

export const environment = (store: PostgresStore) => ({ repository: connectionRepository(store), vault: store.vault, oauth: { clients: store.oauthClients, fetch: store.providerFetch }, sending: store.providerSending, smtp: store.smtpConnections, scanner: store.scanner });
