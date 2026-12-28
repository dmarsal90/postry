// Upgrade check: data written by the V4 sources (argv[2], default base/v4) is read and used by the current ones.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const old = resolve(process.argv[2] ?? 'base/v4');
const load = async (root) => ({
  Postry: (await import(join(root, 'src/index.js'))).Postry,
  PostgresStore: (await import(join(root, 'src/postgres-store.js'))).PostgresStore,
});
const before = await load(old);
const after = await load(process.cwd());
const encryption = { activeKey: 'k1', keys: { k1: Buffer.alloc(32, 9) } };
const domainResolver = (record) => ({ resolveTxt: async () => [[record.value]] });

async function seed(store, key) {
  const domain = await store.createDomain({ apiKey: key, domain: 'a.test' });
  if (!domain.verified) await store.verifyDomain({ apiKey: key, domain: 'a.test', resolver: domainResolver(domain.verificationRecord) });
  await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const ids = { drafts: [], messages: [] };
  for (let n = 0; n < 5; n += 1) {
    ids.drafts.push((await store.saveDraft({ apiKey: key, from: 'x@a.test', to: ['r@remote.test'], subject: `d${n}`, text: `body ${n}` })).id);
    ids.messages.push((await store.send({ apiKey: key, from: 'x@a.test', to: ['r@remote.test'], subject: `m${n}`, text: `body ${n}`, idempotencyKey: `i${n}` })).id);
  }
  return ids;
}

async function verify(store, key, ids, backend) {
  for (const [n, id] of ids.drafts.entries()) assert.equal((await store.getDraft?.({ apiKey: key, id }))?.text, `body ${n}`, `${backend} draft`);
  const seen = [];
  let cursor = {};
  for (;;) {
    const page = await store.listMessages({ apiKey: key, limit: 2, ...cursor });
    if (!page.length) break;
    seen.push(...page.map((row) => row.id));
    cursor = { before: new Date(page.at(-1).createdAt).toISOString(), beforeId: page.at(-1).id };
    assert.ok(seen.length <= 20, `${backend} pagination loops`);
  }
  assert.deepEqual([...seen].sort(), [...ids.messages].sort(), `${backend} pagination`);
  const again = await store.send({ apiKey: key, from: 'x@a.test', to: ['r@remote.test'], subject: 'm0', text: 'body 0', idempotencyKey: 'i0' });
  assert.equal(again.duplicate, true, `${backend} idempotency`);
  assert.deepEqual([(await store.reencrypt()).rows > -1, (await store.listDrafts({ apiKey: key })).length], [true, 5]);
}

const dataDir = await mkdtemp(join(tmpdir(), 'postry-upgrade-'));
try {
  let mail = await before.Postry.create({ dataDir, encryption });
  const tenant = mail.createTenant({ id: 'local', name: 't' });
  const project = mail.createProject({ tenantId: tenant.id, name: 'p' });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' }).secret;
  const ids = await seed(mail, key);
  await mail.close();
  mail = await after.Postry.create({ dataDir, encryption });
  await verify(mail, key, ids, 'sqlite');
  await mail.close();
  console.log('sqlite upgrade ok');
} finally { await rm(dataDir, { recursive: true, force: true }); }

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
let store = new before.PostgresStore({ connectionString, encryption });
await store.migrate();
const tenant = await store.createTenant({ name: 't' });
const project = await store.createProject({ tenantId: tenant.id, name: 'p' });
const key = (await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' })).secret;
const ids = await seed(store, key);
await store.close();
store = new after.PostgresStore({ connectionString, encryption });
await Promise.all([store.migrate(), store.migrate()]);
await verify(store, key, ids, 'postgres');
const { rows } = await store.pool.query('SELECT max(version) AS version FROM postry_schema_migrations');
assert.equal(rows[0].version, 7);
await store.close();
console.log('postgres upgrade ok');
