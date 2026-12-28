// POSTRY-025 acceptance: every SELECT/UPDATE/DELETE the engine runs has an index path ("EXPLAIN without SCAN").
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';

const txt = new Map();
const domainResolver = { resolveTxt: async (name) => [[txt.get(name)]] };
async function exercise(store, key, worker) {
  const domain = await store.createDomain({ apiKey: key, domain: 'a.test' });
  txt.set(domain.verificationRecord.name, domain.verificationRecord.value);
  await store.verifyDomain({ apiKey: key, domain: 'a.test' });
  const box = await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const draft = await store.saveDraft({ apiKey: key, from: 'x@a.test', to: ['in@a.test'], subject: 's', text: 't' });
  await store.sendDraft({ apiKey: key, id: draft.id, idempotencyKey: 'i' });
  await worker();
  const [message] = await store.listMessages({ apiKey: key, before: new Date(Date.now() + 1000).toISOString(), beforeId: 'z' });
  await store.getMessage({ apiKey: key, id: message.id });
  await store.listDrafts({ apiKey: key });
  await store.listMailboxes({ apiKey: key });
  await store.listMailboxMessages({ apiKey: key, mailboxId: box.id });
  await store.listThreads({ apiKey: key, mailboxId: box.id });
  await store.listEvents({ apiKey: key });
  await store.queueStats({ apiKey: key });
}
const relevant = (sql) => /^\s*(SELECT|UPDATE|DELETE|WITH)\b/i.test(sql) && /\b(FROM|UPDATE)\b/i.test(sql);
const report = { sqlite: [], postgres: [] };

const dataDir = await mkdtemp(join(tmpdir(), 'postry-explain-'));
const mail = await Postry.create({ dataDir, domainResolver });
const tenant = mail.createTenant({ name: 't' });
const project = mail.createProject({ tenantId: tenant.id, name: 'p' });
const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' }).secret;
const statements = new Set();
const prepare = mail.db.prepare.bind(mail.db);
mail.db.prepare = (sql) => { statements.add(sql); return prepare(sql); };
await exercise(mail, key, () => mail.processNext());
for (const sql of [...statements].filter(relevant)) {
  const plan = prepare(`EXPLAIN QUERY PLAN ${sql}`).all().map((row) => row.detail);
  if (plan.some((line) => /^SCAN (?!CONSTANT)/.test(line) && !/USING (COVERING )?INDEX/.test(line))) report.sqlite.push({ sql: sql.replace(/\s+/g, ' '), plan });
}
report.sqliteStatements = [...statements].filter(relevant).length;
await mail.close();
await rm(dataDir, { recursive: true, force: true });

const store = new PostgresStore({ connectionString: process.env.POSTRY_TEST_POSTGRES_URL, domainResolver });
await store.migrate();
const t = await store.createTenant({ name: 't' });
const p = await store.createProject({ tenantId: t.id, name: 'p' });
const pgKey = (await store.createApiKey({ tenantId: t.id, projectId: p.id, name: 'k' })).secret;
const seen = new Map();
const record = (target) => {
  const query = target.query.bind(target);
  target.query = (sql, values, ...rest) => { if (typeof sql === 'string') seen.set(sql, values ?? []); return query(sql, values, ...rest); };
  return target;
};
const hooked = new WeakSet();
store.pool.on('acquire', (client) => { if (!hooked.has(client)) { hooked.add(client); record(client); } });
await exercise(store, pgKey, async () => {
  const job = await store.claimMessage();
  await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
});
const client = await store.pool.connect();
await client.query('SET enable_seqscan=off');
const explained = [...seen].filter(([sql]) => relevant(sql) && !/pg_advisory|information_schema|pg_/.test(sql));
for (const [sql, values] of explained) {
  const plan = (await client.query(`EXPLAIN ${sql}`, values)).rows.map((row) => row['QUERY PLAN']);
  if (plan.some((line) => /Seq Scan/.test(line))) report.postgres.push({ sql: sql.replace(/\s+/g, ' '), plan });
}
report.postgresStatements = explained.length;
client.release();
await store.close();
console.log(JSON.stringify(report, null, 2));
