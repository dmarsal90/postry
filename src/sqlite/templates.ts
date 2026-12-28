// SQLite: templates and their history.
import { randomUUID } from 'node:crypto';
import { assertVariables, httpError, renderTemplate as applyTemplate, validateTemplate, validateVersion, MAX_TEMPLATE_VERSIONS } from '../rules.js';
import { encryptionContext } from '../vault.js';
import type { Keyed, RenderInput, TemplateInput } from '../../types/common.js';
import type { KeyRow } from './context.js';
import { now, assertOpen, assertRoom, requireOwner, openBodies, deleteOne, transaction } from './context.js';
import type { Postry } from '../index.js';

type Content = { subject: string; text: string; html: string };

export function deleteTemplate(store: Postry, { apiKey, name }: Partial<Keyed & { name: string }> = {}) {
  return deleteOne(store, apiKey, 'manage', 'DELETE FROM templates WHERE tenant_id=? AND project_id=? AND name=?', name, 'template');
}

function addVersion(store: Postry, owner: KeyRow, templateId: string, version: number, { subject, text, html }: Content, createdAt: string): void {
  const id = randomUUID();
  const seal = (value: string, column: string) => store.vault.seal(value, encryptionContext('template_versions', id, column, owner.tenant_id, owner.project_id));
  store.db.prepare('INSERT INTO template_versions(id,tenant_id,project_id,template_id,version,subject,text_body,html_body,created_at) VALUES(?,?,?,?,?,?,?,?,?)')
    .run(id, owner.tenant_id, owner.project_id, templateId, version, subject, seal(text, 'text_body'), seal(html, 'html_body'), createdAt);
}

export function saveTemplate(store: Postry, input: TemplateInput) {
  assertOpen(store);
  const owner = requireOwner(store, input?.apiKey, 'manage');
  const { name, subject, text, html } = validateTemplate(input);
  return transaction(store, () => {
    const existing = store.db.prepare('SELECT id,subject,text_body AS text,html_body AS html,updated_at AS updatedAt FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
      .get(owner.tenant_id, owner.project_id, name);
    if (!existing) assertRoom(store, 'templates', 'templates', owner);
    const templateId: string = existing?.id ?? randomUUID();
    const seal = (value: string, column: string) => store.vault.seal(value, encryptionContext('templates', templateId, column, owner.tenant_id, owner.project_id));
    const timestamp = now();
    store.db.prepare(`INSERT INTO templates(id,tenant_id,project_id,name,subject,text_body,html_body,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)
      ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,text_body=excluded.text_body,html_body=excluded.html_body,updated_at=excluded.updated_at`)
      .run(templateId, owner.tenant_id, owner.project_id, name, subject, seal(text, 'text_body'), seal(html, 'html_body'), timestamp, timestamp);
    let { version } = store.db.prepare('SELECT coalesce(max(version),0) AS version FROM template_versions WHERE template_id=?').get(templateId);
    // A template saved before versions existed keeps what it had as version 1.
    if (!version && existing) addVersion(store, owner, templateId, ++version, openBodies(store, existing, 'templates', templateId, owner.tenant_id, owner.project_id), existing.updatedAt);
    addVersion(store, owner, templateId, ++version, { subject, text, html }, timestamp);
    store.db.prepare('DELETE FROM template_versions WHERE template_id=? AND version<=?').run(templateId, version - MAX_TEMPLATE_VERSIONS);
    const row = store.db.prepare('SELECT id,name,subject,text_body AS text,html_body AS html,created_at AS createdAt,updated_at AS updatedAt FROM templates WHERE id=?').get(templateId);
    return { ...openBodies(store, row, 'templates', templateId, owner.tenant_id, owner.project_id), version };
  });
}

export function listTemplateVersions(store: Postry, { apiKey, name }: Partial<Keyed & { name: string }> = {}) {
  assertOpen(store);
  const owner = requireOwner(store, apiKey, 'read');
  const template = store.db.prepare('SELECT id FROM templates WHERE tenant_id=? AND project_id=? AND name=?').get(owner.tenant_id, owner.project_id, String(name));
  if (!template) throw httpError('template not found', 404);
  return store.db.prepare('SELECT id,version,subject,text_body AS text,html_body AS html,created_at AS createdAt FROM template_versions WHERE template_id=? ORDER BY version DESC')
    .all(template.id).map(({ id, ...row }) => openBodies(store, row, 'template_versions', id, owner.tenant_id, owner.project_id));
}

export function renderTemplate(store: Postry, { apiKey, name, version, variables = {} }: RenderInput) {
  const owner = requireOwner(store, apiKey, 'send');
  assertVariables(variables);
  const wanted = validateVersion(version);
  const table = wanted ? 'template_versions' : 'templates';
  const stored = store.db.prepare(wanted
    ? `SELECT v.id,v.subject,v.text_body AS text,v.html_body AS html FROM template_versions v JOIN templates t ON t.id=v.template_id
       WHERE t.tenant_id=? AND t.project_id=? AND t.name=? AND v.version=?`
    : 'SELECT id,subject,text_body AS text,html_body AS html FROM templates WHERE tenant_id=? AND project_id=? AND name=?')
    .get(owner.tenant_id, owner.project_id, name, ...(wanted ? [wanted] : []));
  if (!stored) throw httpError('template not found', 404);
  return applyTemplate(openBodies(store, stored, table, stored.id, owner.tenant_id, owner.project_id), variables);
}
