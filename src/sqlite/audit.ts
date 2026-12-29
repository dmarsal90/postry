// SQLite: storage of the audit trail.
import { randomUUID } from 'node:crypto';
import type { AuditSink } from '../audit.js';
import { validateLimit } from '../rules.js';
import type { Paging } from '../../types/common.js';
import { authenticate, now, page, requireOwner } from './context.js';
import type { Postry } from '../index.js';

export const auditSink = (store: Postry): AuditSink => ({
  actor(input) {
    // A sign-in names only the project.
    if (input?.apiKey === undefined && input?.password !== undefined) {
      const project = store.db.prepare('SELECT tenant_id FROM projects WHERE id=?').get(String(input.projectId));
      return project ? { tenantId: project.tenant_id, projectId: input.projectId, keyId: null } : null;
    }
    if (input?.apiKey === undefined) return input?.tenantId && input?.projectId ? { tenantId: input.tenantId, projectId: input.projectId, keyId: null } : null;
    const key = authenticate(store, input.apiKey, undefined, true);
    return key && { tenantId: key.tenant_id, projectId: key.project_id, keyId: key.id };
  },
  record({ tenantId, projectId, keyId, action, target, outcome }) {
    // An action on a project that does not exist has no trail to join.
    store.db.prepare(`INSERT INTO audit_events(id,tenant_id,project_id,key_id,action,target,outcome,created_at)
      SELECT ?,tenant_id,id,?,?,?,?,? FROM projects WHERE tenant_id=? AND id=?`).run(randomUUID(), keyId, action, target, outcome, now(), tenantId, projectId);
  },
});

export function listAuditEvents(store: Postry, { apiKey, limit = 50, before, beforeId }: Paging = {}) {
  const cursor = page(before, beforeId, 'created_at');
  const owner = requireOwner(store, apiKey, 'manage');
  validateLimit(limit);
  return store.db.prepare(`SELECT id,key_id AS keyId,action,target,outcome,created_at AS createdAt FROM audit_events
    WHERE tenant_id=? AND project_id=? ${cursor.sql} ${cursor.order} LIMIT ?`).all(owner.tenant_id, owner.project_id, ...cursor.args, limit);
}
