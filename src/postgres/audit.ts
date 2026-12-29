// PostgreSQL: storage of the audit trail.
import { randomUUID } from 'node:crypto';
import type { AuditSink } from '../audit.js';
import { pageCursor, validateLimit } from '../rules.js';
import type { Paging } from '../../types/common.js';
import { authenticate, requireOwner } from './context.js';
import type { PostgresStore } from '../postgres-store.js';

export const auditSink = (store: PostgresStore): AuditSink => ({
  async actor(input) {
    // A sign-in names only the project.
    if (input?.apiKey === undefined && input?.password !== undefined) {
      const { rows: [project] } = await store.pool.query('SELECT tenant_id AS "tenantId" FROM postry_projects WHERE id=$1', [String(input.projectId)]);
      return project ? { tenantId: project.tenantId, projectId: input.projectId, keyId: null } : null;
    }
    if (input?.apiKey === undefined) return input?.tenantId && input?.projectId ? { tenantId: input.tenantId, projectId: input.projectId, keyId: null } : null;
    const key = await authenticate(store, input.apiKey, undefined, true);
    return key && { tenantId: key.tenantId, projectId: key.projectId, keyId: key.keyId! };
  },
  async record({ tenantId, projectId, keyId, action, target, outcome }) {
    // An action on a project that does not exist has no trail to join.
    await store.pool.query(`INSERT INTO postry_audit_events(id,tenant_id,project_id,key_id,action,target,outcome)
      SELECT $1,tenant_id,id,$2,$3,$4,$5 FROM postry_projects WHERE tenant_id=$6 AND id=$7`, [randomUUID(), keyId, action, target, outcome, tenantId, projectId]);
  },
});

export async function listAuditEvents(store: PostgresStore, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const { time, id } = pageCursor(before, beforeId);
  const owner = await requireOwner(store, apiKey, 'manage');
  validateLimit(limit);
  const { rows } = await store.pool.query(`SELECT id::text AS id,key_id AS "keyId",action,target,outcome,created_at AS "createdAt" FROM postry_audit_events
    WHERE tenant_id=$1 AND project_id=$2 AND ($4::timestamptz IS NULL OR created_at<$4 OR (created_at=$4 AND id::text COLLATE "C"<$5))
    ORDER BY created_at DESC, id::text COLLATE "C" DESC LIMIT $3`, [owner.tenantId, owner.projectId, limit, time, id]);
  return rows;
}
