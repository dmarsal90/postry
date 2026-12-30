// V3: keys, scopes, limits, deletion, encryption at rest and API hardening, on both backends.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { connect } from 'node:net';
import { mkdtemp, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { account, deliver, fixture, message, resolverFor, sink, wait } from '../../v2/tests/helpers.mjs';
import { discard } from '../../../test/scratch.js';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const key32 = () => randomBytes(32);

async function sqlite(t, options = {}) {
  const env = await fixture(t, options);
  const rows = (table) => env.mail.db.prepare(`SELECT * FROM ${table}`).all();
  return { api: env.mail, key: env.key, tenant: env.tenant, project: env.project, rows, txt: env.txt, table: (name) => name };
}

async function postgres(t, options = {}) {
  const txt = new Map();
  const store = new PostgresStore({ connectionString, domainResolver: resolverFor(txt), ...options });
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  await store.pool.query('TRUNCATE postry_mailbox_addresses');
  t.after(() => store.close());
  const tenant = await store.createTenant({ name: 'a' });
  const project = await store.createProject({ tenantId: tenant.id, name: 'a' });
  const key = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'a' });
  const created = await store.createDomain({ apiKey: key.secret, domain: 'a.test' });
  txt.set(created.verificationRecord.name, created.verificationRecord.value);
  await store.verifyDomain({ apiKey: key.secret, domain: 'a.test' });
  const rows = async (name) => (await store.pool.query(`SELECT * FROM postry_${name}`)).rows;
  return { api: store, key, tenant, project, rows, txt };
}

const status = async (operation) => { try { await operation(); return 200; } catch (error) { return error.statusCode ?? error.message; } };

for (const [backend, make, options] of [['sqlite', sqlite, {}], ['postgres', postgres, { skip: connectionString ? false : 'no PostgreSQL' }]]) {
  test(`${backend}: an expiry given with a timezone offset or another format is honoured`, options, async (t) => {
    const { api, tenant, project } = await make(t);
    const past = new Date(Date.now() - 60_000);
    const offset = `${new Date(past.getTime() + 14 * 3_600_000).toISOString().slice(0, -1)}+14:00`;
    for (const expiresAt of [offset, past.toUTCString()]) {
      const created = await api.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'x', expiresAt });
      assert.equal(await status(() => api.listDomains({ apiKey: created.secret })), 401, expiresAt);
    }
  });

  test(`${backend}: scopes restrict what a key can do`, options, async (t) => {
    const { api, tenant, project } = await make(t);
    const make1 = (scopes) => api.createApiKey({ tenantId: tenant.id, projectId: project.id, name: scopes.join(), scopes });
    const reader = await make1(['read']);
    const sender = await make1(['send']);
    assert.equal(await status(() => api.listMessages({ apiKey: reader.secret })), 200);
    assert.equal(await status(() => api.send(message(reader.secret))), 403);
    assert.equal(await status(() => api.createMailbox({ apiKey: reader.secret, address: 'z@a.test' })), 403);
    assert.equal(await status(() => api.send(message(sender.secret))), 200);
    assert.equal(await status(() => api.listMessages({ apiKey: sender.secret })), 403);
    assert.equal(await status(() => make1(['admin'])), 400);
  });

  test(`${backend}: rotating a key keeps its scopes and retires the old secret`, options, async (t) => {
    const { api, tenant, project } = await make(t);
    const old = await api.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'r', scopes: ['read'] });
    const next = await api.rotateApiKey({ tenantId: tenant.id, projectId: project.id, keyId: old.id });
    assert.equal(await status(() => api.listDomains({ apiKey: old.secret })), 401);
    assert.equal(await status(() => api.listDomains({ apiKey: next.secret })), 200);
    assert.equal(await status(() => api.send(message(next.secret))), 403);
    assert.equal(await status(() => api.rotateApiKey({ tenantId: tenant.id, projectId: project.id, keyId: old.id })), 404);
  });

  test(`${backend}: resource limits stop unbounded growth`, options, async (t) => {
    const { api, key } = await make(t, { limits: { mailboxes: 2, drafts: 1, templates: 1 } });
    for (const name of ['m1', 'm2']) await api.createMailbox({ apiKey: key.secret, address: `${name}@a.test` });
    assert.equal(await status(() => api.createMailbox({ apiKey: key.secret, address: 'm3@a.test' })), 429);
    await api.saveDraft({ apiKey: key.secret, from: 'x@a.test' });
    assert.equal(await status(() => api.saveDraft({ apiKey: key.secret, from: 'x@a.test' })), 429);
    await api.saveTemplate({ apiKey: key.secret, name: 'n', subject: 's', text: 't' });
    assert.equal(await status(() => api.saveTemplate({ apiKey: key.secret, name: 'n2', subject: 's', text: 't' })), 429);
    assert.equal(await status(() => api.saveTemplate({ apiKey: key.secret, name: 'n', subject: 's', text: 'changed' })), 200);
  });

  test(`${backend}: deleting frees the address and stays inside the project`, options, async (t) => {
    const { api, key } = await make(t);
    const box = await api.createMailbox({ apiKey: key.secret, address: 'm@a.test' });
    await api.createAlias({ apiKey: key.secret, mailboxId: box.id, address: 'alias@a.test' });
    const tenant = await api.createTenant({ name: 'b' });
    const project = await api.createProject({ tenantId: tenant.id, name: 'b' });
    const other = await api.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'b' });
    assert.equal(await status(() => api.deleteMailbox({ apiKey: other.secret, id: box.id })), 404);
    await api.deleteMailbox({ apiKey: key.secret, id: box.id });
    await api.createMailbox({ apiKey: key.secret, address: 'alias@a.test' });
    await api.createMailbox({ apiKey: key.secret, address: 'm@a.test' });
    await api.deleteDomain({ apiKey: key.secret, domain: 'a.test' });
    assert.equal(await status(() => api.send(message(key.secret))), 403);
  });

  test(`${backend}: purge removes finished mail older than the cutoff and nothing else`, options, async (t) => {
    const { api, key, rows } = await make(t);
    await api.send(message(key.secret));
    assert.equal((await api.purge({ apiKey: key.secret, before: new Date(Date.now() + 60_000).toISOString() })).messages, 0);
    if (backend === 'sqlite') api.processNext();
    else { const job = await api.claimMessage(); await api.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId }); }
    assert.equal((await api.purge({ apiKey: key.secret, before: new Date(Date.now() - 60_000).toISOString() })).messages, 0);
    assert.equal((await api.purge({ apiKey: key.secret, before: new Date(Date.now() + 60_000).toISOString() })).messages, 1);
    assert.equal((await rows('messages')).length, 0);
    assert.equal((await rows('jobs')).length, 0);
  });

  test(`${backend}: listings can be paged backwards in time`, options, async (t) => {
    const { api, key } = await make(t);
    for (const subject of ['one', 'two', 'three']) { await api.send(message(key.secret, { subject })); await wait(5); }
    const first = await api.listMessages({ apiKey: key.secret, limit: 2 });
    const rest = await api.listMessages({ apiKey: key.secret, limit: 2, before: new Date(first.at(-1).createdAt ?? first.at(-1).created_at).toISOString() });
    assert.deepEqual([...first, ...rest].map((item) => item.subject), ['three', 'two', 'one']);
  });

  test(`${backend}: bodies are encrypted at rest, readable through the API and re-keyed on rotation`, options, async (t) => {
    const keys = { k1: key32() };
    const env = await make(t, { encryption: { activeKey: 'k1', keys } });
    const { api, key, rows } = env;
    const secretText = 'TOP-SECRET-BODY';
    await api.saveDraft({ apiKey: key.secret, from: 'x@a.test', to: ['r@remote.test'], text: secretText });
    await api.saveTemplate({ apiKey: key.secret, name: 'n', subject: 's', text: secretText });
    await api.send(message(key.secret, { text: secretText, html: `<p>${secretText}</p>` }));
    const dump = async () => JSON.stringify([await rows('drafts'), await rows('templates'), await rows('messages')]);
    assert.doesNotMatch(await dump(), /TOP-SECRET/);
    assert.equal((await api.listDrafts({ apiKey: key.secret }))[0].text, secretText);
    assert.equal((await api.renderTemplate({ apiKey: key.secret, name: 'n' })).text, secretText);
    const before = await dump();
    api.vault.use({ activeKey: 'k2', keys: { ...keys, k2: key32() } });
    assert.ok((await api.reencrypt()).rows >= 3);
    assert.notEqual(await dump(), before);
    assert.doesNotMatch(await dump(), /pe1:k1:/);
    assert.equal((await api.listDrafts({ apiKey: key.secret }))[0].text, secretText);
  });
}

test('encrypted bodies reach the peer in clear and inbound mail is sealed', async (t) => {
  const smtp = await sink(t);
  const { mail, key } = await fixture(t, { encryption: { activeKey: 'k', keys: { k: key32() } }, smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  const box = mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  mail.send(message(key.secret, { text: 'WIRE-TEXT' }));
  await mail.deliverNext();
  assert.match(smtp.received[0], new RegExp(Buffer.from('WIRE-TEXT').toString('base64')));
  const listener = await mail.listenSmtp();
  await deliver(listener.port, { data: 'From: s@evil.test\r\nSubject: s\r\n\r\nINBOUND-SECRET' });
  assert.doesNotMatch(Buffer.from(mail.db.prepare('SELECT raw_mime FROM inbound_messages').get().raw_mime).toString('latin1'), /INBOUND-SECRET/);
  assert.match(mail.listMailboxMessages({ apiKey: key.secret, mailboxId: box.id })[0].text, /INBOUND-SECRET/);
});

test('.test addresses skip DNS only while nothing can leave the machine', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-v3-'));
  const mail = await Postry.create({ dataDir, smtpTransport: { host: '127.0.0.1', port: 9 } });
  t.after(() => mail.close());
  discard(dataDir);
  mail.createTenant({ id: 'local', name: 'l' });
  const project = mail.createProject({ tenantId: 'local', name: 'p' });
  const key = mail.createApiKey({ tenantId: 'local', projectId: project.id, name: 'k' });
  assert.throws(() => mail.send({ apiKey: key.secret, from: 'x@dev.test', to: ['r@remote.example'], subject: 's', text: 't' }), { statusCode: 403 });
});

test('a foreign address answers the same whether or not it exists', async (t) => {
  const { mail, key, txt } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'here@a.test' });
  const other = account(mail, 'b');
  const attempt = (address) => status(() => mail.createMailbox({ apiKey: other.key.secret, address }));
  assert.equal(await attempt('here@a.test'), 403);
  assert.equal(await attempt('absent@a.test'), 403);
  assert.ok(txt);
});

test('one source cannot hold more than its share of SMTP connections', async (t) => {
  const { mail } = await fixture(t);
  const smtp = await mail.listenSmtp({ maxConnectionsPerIp: 5 });
  const replies = [];
  const sockets = Array.from({ length: 12 }, () => connect(smtp.port, '127.0.0.1').on('error', () => {}).once('data', (chunk) => replies.push(String(chunk).slice(0, 3))));
  t.after(() => sockets.forEach((socket) => socket.destroy()));
  await wait(600);
  assert.equal(replies.filter((code) => code === '220').length, 5);
  sockets.forEach((socket) => socket.destroy());
  await wait(400);
  const again = connect(smtp.port, '127.0.0.1');
  const code = await new Promise((resolve) => again.once('data', (chunk) => resolve(String(chunk).slice(0, 3))));
  again.destroy();
  assert.equal(code, '220', 'closed connections must be released');
});

test('a full project stops accepting inbound mail', async (t) => {
  const { mail, key } = await fixture(t, { limits: { storedBytes: 2000 } });
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp();
  const send = () => deliver(smtp.port, { data: `Subject: s\r\n\r\n${'x'.repeat(1500)}` });
  assert.match(await send(), /^250/);
  assert.match(await send(), /^452/);
});

test('the API authenticates before reading a body and never reports internal errors as 400', async (t) => {
  const { mail, key } = await fixture(t);
  const api = await mail.listen();
  const post = (path, body, secret) => fetch(`http://127.0.0.1:${api.port}${path}`, { method: 'POST', body,
    headers: secret ? { authorization: `Bearer ${secret}` } : {} });
  assert.equal((await post('/api/v1/messages', '{broken', undefined)).status, 401);
  assert.equal((await post('/api/v1/messages', 'null', key.secret)).status, 400);
  assert.equal((await post('/api/v1/messages', '{broken', key.secret)).status, 400);
  mail.send = () => { throw new TypeError('secret internal detail'); };
  const broken = await post('/api/v1/messages', '{}', key.secret);
  assert.equal(broken.status, 500);
  assert.doesNotMatch(await broken.text(), /secret internal/);
});

test('an existing data directory keeps its permissions and a backup is never world readable', { skip: process.platform === 'win32' && 'Windows ignores POSIX modes' }, async (t) => {
  const { mail, dataDir } = await fixture(t);
  const { chmod } = await import('node:fs/promises');
  await chmod(dataDir, 0o755);
  const again = await Postry.create({ dataDir });
  await again.close();
  assert.equal((await stat(dataDir)).mode & 0o777, 0o755);
  const { path } = await mail.backup({ destination: join(dataDir, 'out', 'copy.sqlite') });
  assert.equal((await stat(path)).mode & 0o777, 0o600);
});

test('a domain whose TXT record disappears is eventually unverified', async (t) => {
  const { mail, key, txt } = await fixture(t);
  txt.clear();
  const later = (days) => new Date(Date.now() + days * 86_400_000);
  for (let day = 1; day <= 2; day += 1) await mail.revalidateDomains({ now: later(day) });
  assert.equal(mail.listDomains({ apiKey: key.secret })[0].verified, true);
  await mail.revalidateDomains({ now: later(3) });
  assert.equal(mail.listDomains({ apiKey: key.secret })[0].verified, false);
});
