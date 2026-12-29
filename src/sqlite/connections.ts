// SQLite: storage of provider connections.
import type { ConnectionOwner, ConnectionRepository, ConnectionRow, ImportedMessage } from '../connections.js';
import { httpError } from '../rules.js';
import { now, recordEvent, requireOwner, transaction } from './context.js';
import { insertInbound } from './inbound-store.js';
import type { Postry } from '../index.js';

const COLUMNS = 'id,provider,account,status,scopes,secret,created_at AS createdAt';
const at = ({ tenantId, projectId }: ConnectionOwner, ...rest: unknown[]) => [tenantId, projectId, ...rest];

export function connectionRepository(store: Postry): ConnectionRepository {
  const run = (sql: string, params: unknown[]) => { store.db.prepare(sql).run(...params); };
  const find = (owner: ConnectionOwner, id: string): ConnectionRow | undefined =>
    store.db.prepare(`SELECT ${COLUMNS} FROM provider_connections WHERE tenant_id=? AND project_id=? AND id=? AND status IN ('active','revoked')`).get(...at(owner, id));
  return {
    owner(apiKey, scope) {
      const key = requireOwner(store, apiKey, scope);
      return { tenantId: key.tenant_id, projectId: key.project_id };
    },
    insert: (owner, { id, provider, secret, stateHash, expiresAt }) => run(`INSERT INTO provider_connections(tenant_id,project_id,id,provider,status,scopes,secret,state_hash,expires_at,created_at)
      VALUES(?,?,?,?,'pending','',?,?,?,?)`, at(owner, id, provider, secret, stateHash, expiresAt, now())),
    claim: (owner, stateHash, instant) => store.db.prepare(`UPDATE provider_connections SET status='completing' WHERE tenant_id=? AND project_id=? AND state_hash=? AND status='pending' AND expires_at>?
      RETURNING ${COLUMNS}`).get(...at(owner, stateHash, instant)),
    activate: (owner, id, { provider, account, scopes, secret }) => transaction(store, () => {
      run('DELETE FROM provider_connections WHERE tenant_id=? AND project_id=? AND provider=? AND account=? AND id<>?', at(owner, provider, account, id));
      run("UPDATE provider_connections SET status='active',account=?,scopes=?,secret=?,state_hash=NULL,expires_at=NULL WHERE tenant_id=? AND project_id=? AND id=?", [account, scopes, secret, ...at(owner, id)]);
    }),
    find,
    list: (owner) => store.db.prepare(`SELECT ${COLUMNS} FROM provider_connections WHERE tenant_id=? AND project_id=? AND status IN ('active','revoked') ORDER BY created_at,id`).all(...at(owner)),
    update: (owner, id, previous, { status, secret }) => run('UPDATE provider_connections SET status=?,secret=? WHERE tenant_id=? AND project_id=? AND id=? AND secret=?', [status, secret, ...at(owner, id, previous)]),
    remove: (owner, id) => run('DELETE FROM provider_connections WHERE tenant_id=? AND project_id=? AND id=?', at(owner, id)),
    removeExpired: (owner, instant) => run("DELETE FROM provider_connections WHERE tenant_id=? AND project_id=? AND status IN ('pending','completing') AND expires_at<=?", at(owner, instant)),
    hasMailbox: (owner, mailboxId) => Boolean(store.db.prepare('SELECT 1 FROM mailboxes WHERE tenant_id=? AND project_id=? AND id=?').get(...at(owner, mailboxId))),
    importMessage: (owner, message) => importMessage(store, owner, message),
  };
}

const FULL = Symbol('mailbox full');

// The mark and the message are written together, so a crash leaves neither.
function importMessage(store: Postry, owner: ConnectionOwner, { mailboxId, sourceHash, raw, content, envelopeFrom, scan }: ImportedMessage): 'imported' | 'duplicate' | 'full' {
  try {
    return transaction(store, () => {
      if (!store.db.prepare('SELECT 1 FROM mailboxes WHERE tenant_id=? AND project_id=? AND id=?').get(...at(owner, mailboxId))) throw httpError('mailbox not found', 404);
      const { changes } = store.db.prepare('INSERT OR IGNORE INTO imported_messages(tenant_id,project_id,mailbox_id,source_hash,created_at) VALUES(?,?,?,?,?)').run(...at(owner, mailboxId, sourceHash, now()));
      if (!changes) return 'duplicate';
      const authResults = { source: 'imap' };
      const status = insertInbound(store, owner, mailboxId, { raw, content, envelopeFrom, status: 'accepted', authResults, scan });
      if (!status) throw FULL;
      recordEvent(store, { ...owner, type: 'inbound.received', data: { mailboxId, status, authResults } });
      return 'imported';
    });
  } catch (error) {
    if (error === FULL) return 'full';
    throw error;
  }
}

export const environment = (store: Postry) => ({ repository: connectionRepository(store), vault: store.vault, oauth: { clients: store.oauthClients, fetch: store.providerFetch }, sending: store.providerSending, smtp: store.smtpConnections, scanner: store.scanner });
