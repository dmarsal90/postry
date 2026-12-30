// V3: poison jobs, restore safety, OpenAPI/SDK parity and key management from the CLI.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { PostryClient } from '../../../src/client.js';
import { createServer } from 'node:http';
import { verifyWebhookSignature } from '../../../src/webhook.js';
import { deliver, fixture, message, resolverFor, sink, wait } from '../../v2/tests/helpers.mjs';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const pgOptions = { skip: connectionString ? false : 'no PostgreSQL' };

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
  return { store, key };
}

test('sqlite: a job that keeps killing its worker is eventually failed', async (t) => {
  const { mail, key } = await fixture(t);
  const sent = mail.send(message(key.secret));
  mail.claimJob({ workerId: 'w' });
  mail.db.prepare('UPDATE jobs SET attempts=100,lease_expires_at=?').run('2000-01-01T00:00:00.000Z');
  assert.equal(mail.claimJob({ workerId: 'w' }), null);
  assert.equal(mail.listMessages({ apiKey: key.secret }).find((item) => item.id === sent.id).status, 'failed');
});

test('postgres: a job that keeps killing its worker is eventually failed', pgOptions, async (t) => {
  const { store, key } = await postgres(t, { maxAttempts: 2 });
  const sent = await store.send(message(key.secret));
  for (let claim = 0; claim < 2; claim += 1) { assert.ok(await store.claimMessage({ leaseMs: 100 })); await wait(200); }
  assert.equal(await store.claimMessage({ leaseMs: 100 }), null);
  assert.equal((await store.getMessage({ apiKey: key.secret, id: sent.id })).status, 'failed');
});

test('postgres: migrate is repeatable, concurrent and refuses a newer schema', pgOptions, async (t) => {
  const { store } = await postgres(t);
  await Promise.all([store.migrate(), store.migrate()]);
  await store.pool.query('INSERT INTO postry_schema_migrations(version) VALUES(999)');
  t.after(async () => { const clean = new PostgresStore({ connectionString }); await clean.pool.query('DELETE FROM postry_schema_migrations WHERE version=999'); await clean.close(); });
  await assert.rejects(store.migrate(), /newer/);
  await store.pool.query('DELETE FROM postry_schema_migrations WHERE version=999');
});

test('restore rejects a wrong checksum and leftover journal files', async (t) => {
  const { mail } = await fixture(t);
  const root = await mkdtemp(join(tmpdir(), 'postry-v3-restore-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const backup = await mail.backup({ destination: join(root, 'b.sqlite') });
  await assert.rejects(Postry.restore({ backupPath: backup.path, dataDir: join(root, 'x'), sha256: '0'.repeat(64) }), /checksum/);
  await mkdir(join(root, 'stale'));
  writeFileSync(join(root, 'stale', 'postry.sqlite-wal'), 'junk');
  await assert.rejects(Postry.restore({ backupPath: backup.path, dataDir: join(root, 'stale') }), /journal/);
  const restored = await Postry.restore({ backupPath: backup.path, dataDir: join(root, 'ok'), sha256: backup.sha256 });
  await restored.close();
});

const spec = readFileSync(new URL('../../../docs/openapi.yaml', import.meta.url), 'utf8').split('\ncomponents:')[0];
const operations = [];
let path = null;
for (const line of spec.split('\n')) {
  const route = line.match(/^ {2}(\/\S+):$/);
  if (route) path = route[1];
  const verb = line.match(/^ {4}(get|post|delete):$/);
  if (verb && path) operations.push([verb[1].toUpperCase(), path.replace(/\{[^}]+\}/g, '00000000-0000-4000-8000-000000000000')]);
}

for (const backend of ['sqlite', 'postgres']) {
  test(`${backend}: every documented operation exists`, backend === 'postgres' ? pgOptions : {}, async (t) => {
    let server;
    let secret;
    if (backend === 'sqlite') { const env = await fixture(t); server = await env.mail.listen(); secret = env.key.secret; }
    else { const env = await postgres(t); server = await env.store.listenApi(); secret = env.key.secret; }
    assert.ok(operations.length >= 25, `parsed ${operations.length}`);
    for (const [method, route] of operations) {
      const response = await fetch(`http://127.0.0.1:${server.port}${route}`, { method, headers: { authorization: `Bearer ${secret}` },
        ...(method === 'POST' ? { body: '{}' } : {}) });
      // The metrics are Prometheus text; everything else is JSON.
      const body = response.headers.get('content-type').startsWith('text/plain') ? {} : await response.json();
      assert.ok(response.status < 500, `${method} ${route} -> ${response.status}`);
      assert.notEqual(body.error?.message, 'route not found', `${method} ${route}`);
      assert.notEqual(body.error?.message, 'not found', `${method} ${route}`);
    }
  });

  test(`${backend}: the SDK can delete, purge and page`, backend === 'postgres' ? pgOptions : {}, async (t) => {
    let server;
    let secret;
    if (backend === 'sqlite') { const env = await fixture(t); server = await env.mail.listen(); secret = env.key.secret; }
    else { const env = await postgres(t); server = await env.store.listenApi(); secret = env.key.secret; }
    const client = new PostryClient({ baseUrl: `http://127.0.0.1:${server.port}`, apiKey: secret });
    const box = await client.createMailbox('sdk@a.test');
    await client.saveTemplate({ name: 'n', subject: 's', text: 't' });
    await client.deleteTemplate('n');
    await client.deleteMailbox(box.id);
    assert.deepEqual((await client.listMailboxes({ before: new Date().toISOString() })).data, []);
    assert.equal((await client.purge(new Date().toISOString())).messages, 0);
    await assert.rejects(client.deleteMailbox(box.id), { status: 404 });
    await assert.rejects(client.resolveDelivery('00000000-0000-4000-8000-000000000000', 'retry'), { status: 404 });
  });
}

test('the CLI creates, rotates and revokes keys', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-v3-cli-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const cli = (...args) => JSON.parse(execFileSync(process.execPath, [fileURLToPath(new URL('../../../bin/postry.js', import.meta.url)), ...args, '--data-dir', dataDir],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));
  const keyFile = (name) => ['--key-file', join(dataDir, name)];
  const { project } = cli('init', ...keyFile('init.key'));
  const created = cli('key', 'create', '--project', project.id, '--scopes', 'read', ...keyFile('created.key'));
  assert.deepEqual(created.scopes, ['read']);
  const rotated = cli('key', 'rotate', '--project', project.id, '--key-id', created.id, ...keyFile('rotated.key'));
  assert.notEqual(readFileSync(join(dataDir, 'rotated.key'), 'utf8'), readFileSync(join(dataDir, 'created.key'), 'utf8'));
  assert.equal(cli('key', 'revoke', '--project', project.id, '--key-id', rotated.id).revoked, true);
});

for (const backend of ['sqlite', 'postgres']) {
  test(`${backend}: webhooks are signed with a timestamp and a stale signature is rejected`, backend === 'postgres' ? pgOptions : {}, async (t) => {
    const requests = [];
    const server = createServer((request, response) => {
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', () => { requests.push({ headers: request.headers, body }); response.end('ok'); });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => server.close());
    const secret = 'w'.repeat(32);
    let api;
    let key;
    const webhook = { url: `http://127.0.0.1:${server.address().port}/`, secret, tenantId: '', projectId: '' };
    if (backend === 'sqlite') { const env = await fixture(t, { webhook }); api = env.mail; key = env.key; Object.assign(api.webhook, { tenantId: env.tenant.id, projectId: env.project.id }); }
    else { const env = await postgres(t, { webhook }); api = env.store; key = env.key; const { rows: [row] } = await api.pool.query('SELECT tenant_id,project_id FROM postry_api_keys'); Object.assign(api.webhook, { tenantId: row.tenant_id, projectId: row.project_id }); }
    await api.send(message(key.secret));
    // SQLite emits its first event on completion; PostgreSQL also emits message.queued.
    if (backend === 'sqlite') api.processNext();
    assert.equal(await api.dispatchEvents(), 1);
    assert.equal(await api.dispatchEvents(), 0);
    const [{ headers, body }] = requests;
    const check = { secret, timestamp: headers['x-postry-timestamp'], body, signature: headers['x-postry-signature'] };
    assert.equal(verifyWebhookSignature(check), true);
    assert.equal(verifyWebhookSignature({ ...check, now: Date.now() + 3_600_000 }), false);
    assert.equal(verifyWebhookSignature({ ...check, body: `${body} ` }), false);
  });
}

test('postgres: an authenticated DSN updates the message and a forged one does not', pgOptions, async (t) => {
  const smtp = await sink(t);
  const { store, key } = await postgres(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  await store.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const { id } = await store.send(message(key.secret));
  await store.deliverNext();
  const receiver = await store.listenSmtp();
  const dsn = (reference) => ['Content-Type: multipart/report; report-type=delivery-status; boundary=b', '', '--b',
    'Content-Type: message/delivery-status', '', 'Final-Recipient: rfc822; r@remote.test', 'Action: failed', 'Status: 5.1.1', '--b',
    'Content-Type: text/rfc822-headers', '', `Message-ID: <${reference}@postry.local>`, '--b--'].join('\r\n');
  const status = async () => (await store.getMessage({ apiKey: key.secret, id })).status;
  for (const forged of [id, `${id}.${'0'.repeat(32)}`]) {
    await deliver(receiver.port, { from: '', data: dsn(forged) });
    assert.equal(await status(), 'accepted_by_smtp');
  }
  const sent = smtp.received[0].match(/^Message-ID: <([^@>]+)@postry\.local>/im)[1];
  await deliver(receiver.port, { from: '', data: dsn(sent) });
  assert.equal(await status(), 'bounced');
  assert.ok((await store.listEvents({ apiKey: key.secret })).some((event) => event.type === 'delivery.bounced'));
});
