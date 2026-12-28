// PostgreSQL: templates and their history.
import { randomUUID } from 'node:crypto';
import { assertVariables, httpError, renderTemplate as applyTemplate, validateTemplate, validateVersion, MAX_TEMPLATE_VERSIONS } from '../rules.js';
import { encryptionContext } from '../vault.js';
import { assertRoom, requireOwner, openBodies, deleteOne, transaction } from './context.js';
export async function deleteTemplate(store, { apiKey, name } = {}) {
    return deleteOne(store, apiKey, 'manage', 'DELETE FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', name, 'template');
}
async function addVersion(store, client, owner, templateId, version, { subject, text, html }, createdAt) {
    const id = randomUUID();
    const seal = (value, column) => store.vault.seal(value, encryptionContext('template_versions', id, column, owner.tenantId, owner.projectId));
    await client.query('INSERT INTO postry_template_versions(id,tenant_id,project_id,template_id,version,subject,text_body,html_body,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)', [id, owner.tenantId, owner.projectId, templateId, version, subject, seal(text, 'text_body'), seal(html, 'html_body'), createdAt]);
}
export async function saveTemplate(store, input) {
    const owner = await requireOwner(store, input?.apiKey, 'manage');
    const { name, subject, text, html } = validateTemplate(input);
    return transaction(store, async (client) => {
        // Locking the project row serializes the quota check and the version numbering.
        await client.query('SELECT id FROM postry_projects WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [owner.tenantId, owner.projectId]);
        const { rows: [existing] } = await client.query('SELECT id,subject,text_body AS text,html_body AS html,updated_at AS "updatedAt" FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', [owner.tenantId, owner.projectId, name]);
        if (!existing)
            await assertRoom(store, client, 'postry_templates', 'templates', owner);
        const templateId = existing?.id ?? randomUUID();
        const seal = (value, column) => store.vault.seal(value, encryptionContext('templates', templateId, column, owner.tenantId, owner.projectId));
        const { rows: [row] } = await client.query(`INSERT INTO postry_templates(id,tenant_id,project_id,name,subject,text_body,html_body)
      VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(tenant_id,project_id,name) DO UPDATE SET subject=excluded.subject,
      text_body=excluded.text_body,html_body=excluded.html_body,updated_at=clock_timestamp()
      RETURNING id,name,subject,text_body AS text,html_body AS html,created_at AS "createdAt",updated_at AS "updatedAt"`, [templateId, owner.tenantId, owner.projectId, name, subject, seal(text, 'text_body'), seal(html, 'html_body')]);
        let { rows: [{ version }] } = await client.query('SELECT coalesce(max(version),0)::integer AS version FROM postry_template_versions WHERE template_id=$1', [templateId]);
        // A template saved before versions existed keeps what it had as version 1.
        if (!version && existing)
            await addVersion(store, client, owner, templateId, ++version, openBodies(store, existing, 'templates', templateId, owner.tenantId, owner.projectId), existing.updatedAt);
        await addVersion(store, client, owner, templateId, ++version, { subject, text, html }, row.updatedAt);
        await client.query('DELETE FROM postry_template_versions WHERE template_id=$1 AND version<=$2', [templateId, version - MAX_TEMPLATE_VERSIONS]);
        return { ...openBodies(store, row, 'templates', templateId, owner.tenantId, owner.projectId), version };
    });
}
export async function listTemplateVersions(store, { apiKey, name } = {}) {
    const owner = await requireOwner(store, apiKey, 'read');
    const template = await store.pool.query('SELECT id FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', [owner.tenantId, owner.projectId, String(name)]);
    if (!template.rowCount)
        throw httpError('template not found', 404);
    const { rows } = await store.pool.query('SELECT id,version,subject,text_body AS text,html_body AS html,created_at AS "createdAt" FROM postry_template_versions WHERE template_id=$1 ORDER BY version DESC', [template.rows[0].id]);
    return rows.map(({ id, ...row }) => openBodies(store, row, 'template_versions', id, owner.tenantId, owner.projectId));
}
export async function renderTemplate(store, { apiKey, name, version, variables = {} }) {
    const owner = await requireOwner(store, apiKey, 'send');
    assertVariables(variables);
    const wanted = validateVersion(version);
    const table = wanted ? 'template_versions' : 'templates';
    const result = await store.pool.query(wanted
        ? `SELECT v.id,v.subject,v.text_body AS text,v.html_body AS html FROM postry_template_versions v JOIN postry_templates t ON t.id=v.template_id
       WHERE t.tenant_id=$1 AND t.project_id=$2 AND t.name=$3 AND v.version=$4`
        : 'SELECT id,subject,text_body AS text,html_body AS html FROM postry_templates WHERE tenant_id=$1 AND project_id=$2 AND name=$3', [owner.tenantId, owner.projectId, name, ...(wanted ? [wanted] : [])]);
    if (!result.rowCount)
        throw httpError('template not found', 404);
    return applyTemplate(openBodies(store, result.rows[0], table, result.rows[0].id, owner.tenantId, owner.projectId), variables);
}
