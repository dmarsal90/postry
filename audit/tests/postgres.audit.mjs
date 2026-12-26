// Needs a disposable PostgreSQL in POSTRY_TEST_POSTGRES_URL. A failure reproduces the finding.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { PostgresStore } from '../../src/postgres-store.js';
import { raw, sink } from './helpers.mjs';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const opts = { skip: !connectionString };
const storeUrl = new URL('../../src/postgres-store.js', import.meta.url).href;
const child = (code) => spawnSync(process.execPath, ['--input-type=module', '-e', `import { PostgresStore } from '${storeUrl}';\n${code}`],
  { encoding: 'utf8', timeout: 15_000 });

async function setup(t, options = {}) {
  const txt = new Map();
  const domainResolver = { resolveTxt: async (name) => {
    if (!txt.has(name)) throw Object.assign(new Error('nx'), { code: 'ENODATA' });
    return [[txt.get(name)]];
  } };
  const store = new PostgresStore({ connectionString, domainResolver, ...options });
  await store.migrate();
  const tenants = [];
  t.after(async () => {
    for (const id of tenants) {
      await store.pool.query('DELETE FROM postry_jobs WHERE tenant_id=$1', [id]);
      await store.pool.query('DELETE FROM postry_tenants WHERE id=$1', [id]);
    }
    await store.close();
  });
  let accountIndex = 0;
  const account = async () => {
    const tenant = await store.createTenant({ name: 'audit' });
    tenants.push(tenant.id);
    const project = await store.createProject({ tenantId: tenant.id, name: 'audit' });
    const key = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'audit' });
    const domain = ['a.test', 'b.test', 'c.test'][accountIndex++] ?? `audit-${tenant.id}.test`;
    const created = await store.createDomain({ apiKey: key.secret, domain });
    txt.set(created.verificationRecord.name, created.verificationRecord.value);
    await store.verifyDomain({ apiKey: key.secret, domain });
    return { tenant, project, key };
  };
  return { store, account };
}

test('POSTRY-004 PostgreSQL: another tenant cannot alias an existing mailbox address', opts, async (t) => {
  const { store, account } = await setup(t);
  const a = await account();
  const b = await account();
  const address = `v-${randomUUID()}@a.test`;
  await store.createMailbox({ apiKey: a.key.secret, address });
  const own = await store.createMailbox({ apiKey: b.key.secret, address: `b-${randomUUID()}@b.test` });
  await assert.rejects(store.createAlias({ apiKey: b.key.secret, mailboxId: own.id, address }), 'alias over a foreign mailbox was accepted');
});

test('POSTRY-008 PostgreSQL pool survives a dropped idle connection', opts, () => {
  const run = child(`
    const store = new PostgresStore({ connectionString: ${JSON.stringify(connectionString)} });
    const other = new PostgresStore({ connectionString: ${JSON.stringify(connectionString)} });
    const { rows } = await store.pool.query('SELECT pg_backend_pid() AS pid');
    await other.pool.query('SELECT pg_terminate_backend($1)', [rows[0].pid]);
    await new Promise((r) => setTimeout(r, 500));
    console.log('alive'); process.exit(0);`);
  assert.equal(run.status, 0, run.stderr.slice(0, 600));
});

test('POSTRY-009 PostgreSQL API survives a malformed request target', opts, () => {
  const run = child(`
    import { connect } from 'node:net';
    const store = new PostgresStore({ connectionString: ${JSON.stringify(connectionString)} });
    const api = await store.listenApi();
    const s = connect(api.port, '127.0.0.1', () => s.write('GET //[ HTTP/1.1\\r\\nHost: x\\r\\nConnection: close\\r\\n\\r\\n'));
    s.on('error', () => {});
    await new Promise((r) => setTimeout(r, 700));
    console.log('alive'); process.exit(0);`);
  assert.equal(run.status, 0, run.stderr.slice(0, 600));
});

test('POSTRY-015 PostgreSQL inbound multi-recipient storage is atomic', opts, async (t) => {
  const { store, account } = await setup(t);
  const a = await account();
  const first = await store.createMailbox({ apiKey: a.key.secret, address: `one-${randomUUID()}@a.test` });
  const second = await store.createMailbox({ apiKey: a.key.secret, address: `two-${randomUUID()}@a.test` });
  const original = store.storeInbound.bind(store);
  store.storeInbound = (input) => input.mailboxId === second.id ? Promise.reject(new Error('injected storage failure')) : original(input);
  const listener = await store.listenSmtp();
  const log = await raw(listener.port, ['EHLO t\r\n', 'MAIL FROM:<x@x.test>\r\n', `RCPT TO:<${first.address}>\r\n`, `RCPT TO:<${second.address}>\r\n`,
    'DATA\r\n', 'Subject: s\r\n\r\nb\r\n.\r\n']);
  assert.match(log, /451/);
  assert.equal((await store.listMailboxMessages({ apiKey: a.key.secret, mailboxId: first.id })).length, 0, 'partial commit: the retry will duplicate');
});

test('POSTRY-016 PostgreSQL: a 550 on every recipient ends as bounced without retries', opts, async (t) => {
  const smtp = await sink(t, { rcpt: '550 no such user' });
  const { store, account } = await setup(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port, retryDelayMs: 0 } });
  const a = await account();
  const sent = await store.send({ apiKey: a.key.secret, from: 'a@a.test', to: ['r@b.test'], subject: 's', text: 't' });
  const first = await store.deliverNext();
  assert.equal(first.status, 'bounced', `status after permanent rejection: ${first.status} (${sent.id})`);
});

test('POSTRY-017 PostgreSQL: concurrent sendDraft sends once', opts, async (t) => {
  const { store, account } = await setup(t);
  const a = await account();
  const draft = await store.saveDraft({ apiKey: a.key.secret, from: 'a@a.test', to: ['r@b.test'], subject: 's', text: 't' });
  await Promise.allSettled(Array.from({ length: 5 }, () => store.sendDraft({ apiKey: a.key.secret, id: draft.id })));
  assert.equal((await store.listMessages({ apiKey: a.key.secret })).length, 1);
});

test('control: PostgreSQL cross-tenant reads are refused', opts, async (t) => {
  const { store, account } = await setup(t);
  const a = await account();
  const b = await account();
  const sent = await store.send({ apiKey: a.key.secret, from: 'a@a.test', to: ['r@b.test'], subject: 's', text: 't' });
  await assert.rejects(store.getMessage({ apiKey: b.key.secret, id: sent.id }), { statusCode: 404 });
});
