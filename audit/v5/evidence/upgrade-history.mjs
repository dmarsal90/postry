// POSTRY-033 acceptance: a database written by every earlier storage version opens, keeps its rows and keeps working.
// argv: directories holding the historical sources (each with src/), extracted with `git archive`.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, basename } from 'node:path';
import { existsSync } from 'node:fs';

const current = { Postry: (await import(resolve('src/index.js'))).Postry, PostgresStore: (await import(resolve('src/postgres-store.js'))).PostgresStore };
const txt = new Map();
const domainResolver = { resolveTxt: async (name) => [[txt.get(name)]] };

// The first version also wanted the scope spelled out next to the key.
async function seed(store, { key, scope }) {
  const domain = await store.createDomain?.({ apiKey: key, domain: 'a.test' });
  if (domain?.verificationRecord) {
    txt.set(domain.verificationRecord.name, domain.verificationRecord.value);
    await store.verifyDomain({ apiKey: key, domain: 'a.test', resolver: domainResolver });
  }
  await store.createMailbox?.({ ...scope, apiKey: key, address: 'in@a.test' });
  await store.saveDraft?.({ apiKey: key, from: 'x@a.test', to: ['r@remote.test'], subject: 'draft', text: 'draft body' });
  await store.send({ apiKey: key, from: 'x@a.test', to: ['r@remote.test'], subject: 'old', text: 'old body', idempotencyKey: 'old' });
}

async function owner(store) {
  const tenant = await store.createTenant({ name: 't' });
  const project = await store.createProject({ tenantId: tenant.id, name: 'p' });
  const scope = { tenantId: tenant.id, projectId: project.id };
  return { scope, key: (await store.createApiKey({ ...scope, name: 'k' })).secret };
}

async function check(store, key) {
  const listed = await store.listMessages({ apiKey: key });
  assert.deepEqual(listed.map((row) => row.subject), ['old']);
  assert.equal((await store.getMessage({ apiKey: key, id: listed[0].id })).text, 'old body');
  const domain = await store.createDomain({ apiKey: key, domain: 'b.test' });
  txt.set(domain.verificationRecord.name, domain.verificationRecord.value);
  await store.verifyDomain({ apiKey: key, domain: 'b.test' });
  assert.ok((await store.send({ apiKey: key, from: 'x@b.test', to: ['r@remote.test'], subject: 'new', text: 'new body' })).id);
  assert.equal((await store.listMessages({ apiKey: key })).length, 2);
}

for (const [index, root] of process.argv.slice(2).entries()) {
  const version = basename(root);
  const { Postry } = await import(resolve(root, 'src/index.js'));
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-history-'));
  let mail = await Postry.create({ dataDir, domainResolver });
  const account = await owner(mail);
  const { key } = account;
  await seed(mail, account);
  await mail.close();
  mail = await current.Postry.create({ dataDir, domainResolver });
  await check(mail, key);
  await mail.close();
  mail = await current.Postry.create({ dataDir, domainResolver });
  assert.equal((await mail.listMessages({ apiKey: key })).length, 2);
  await mail.close();
  await rm(dataDir, { recursive: true, force: true });
  console.log(`sqlite upgrade from ${version}: ok`);

  if (!existsSync(resolve(root, 'src/postgres-store.js'))) continue;
  // One schema per historical version, so that each upgrade starts from an empty database.
  const base = process.env.POSTRY_TEST_POSTGRES_URL;
  const { default: pg } = await import('pg');
  const admin = new pg.Client({ connectionString: base });
  await admin.connect();
  await admin.query(`CREATE SCHEMA h${index}`);
  await admin.end();
  const connectionString = `${base}?options=-csearch_path%3Dh${index}`;
  const { PostgresStore } = await import(resolve(root, 'src/postgres-store.js'));
  let store = new PostgresStore({ connectionString, domainResolver });
  await store.migrate();
  const pgAccount = await owner(store);
  const pgKey = pgAccount.key;
  await seed(store, pgAccount);
  await store.close();
  store = new current.PostgresStore({ connectionString, domainResolver });
  await store.migrate();
  await check(store, pgKey);
  await store.close();
  console.log(`postgres upgrade from ${version}: ok`);
}
