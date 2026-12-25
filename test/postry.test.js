import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../src/index.js';
import { PostryClient } from '../src/client.js';

async function fixture(t) {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-test-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const mail = await Postry.create({ mode: 'local', dataDir });
  t.after(() => mail.close());
  const tenant = mail.createTenant({ name: 'test' });
  const project = mail.createProject({ tenantId: tenant.id, name: 'suite' });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'test-key' });
  return { dataDir, mail, tenant, project, key };
}

const payload = (apiKey, extra = {}) => ({
  apiKey,
  from: 'sender@example.test',
  to: ['reader@example.test'],
  subject: 'Local test',
  text: 'Captured without public delivery.',
  ...extra,
});

test('creates tenant, project and key; key secret is not stored in the database', async (t) => {
  const { mail, key } = await fixture(t);
  assert.match(key.secret, /^ptry_/);
  const stored = mail.db.prepare('SELECT digest FROM api_keys WHERE id=?').get(key.id).digest;
  assert.equal(Buffer.from(stored).includes(Buffer.from(key.secret)), false);
});

test('local capture is durable and idempotent across restart', async (t) => {
  const { dataDir, mail, key, tenant, project } = await fixture(t);
  const first = mail.send(payload(key.secret, { idempotencyKey: 'retry-1' }));
  assert.equal(first.status, 'captured_local');
  assert.equal(first.duplicate, false);
  const duplicate = mail.send(payload(key.secret, { idempotencyKey: 'retry-1' }));
  assert.deepEqual(duplicate, { id: first.id, status: 'captured_local', duplicate: true });
  assert.throws(() => mail.send(payload(key.secret, { idempotencyKey: 'retry-1', text: 'different' })), { statusCode: 409 });
  await mail.close();
  const reopened = await Postry.create({ dataDir });
  t.after(() => reopened.close());
  const records = reopened.listMessages({ apiKey: key.secret });
  assert.equal(records.length, 1);
  assert.equal(records[0].id, first.id);
  assert.equal(records[0].status, 'captured_local');
  assert.ok(tenant.id && project.id);
});

test('rejects a revoked key and rejects a key scoped to another project', async (t) => {
  const { mail, key, tenant } = await fixture(t);
  const otherProject = mail.createProject({ tenantId: tenant.id, name: 'other' });
  assert.throws(() => mail.createMailbox({ tenantId: tenant.id, projectId: otherProject.id, address: 'x@example.test', apiKey: key.secret }), { statusCode: 401 });
  assert.equal(mail.revokeApiKey({ tenantId: tenant.id, projectId: key.projectId, keyId: key.id }), true);
  assert.throws(() => mail.send(payload(key.secret)), { statusCode: 401 });
});

test('validates message header injection and payload size', async (t) => {
  const { mail, key } = await fixture(t);
  assert.throws(() => mail.send(payload(key.secret, { subject: 'hello\r\nBcc: victim@example.test' })), { statusCode: 400 });
  assert.throws(() => mail.send(payload(key.secret, { text: 'x'.repeat(1024 * 1024) })), { statusCode: 413 });
});

test('loopback API supports send/list and rejects non-loopback binding', async (t) => {
  const { mail, key } = await fixture(t);
  assert.throws(() => mail.listen({ host: '0.0.0.0' }), /loopback/);
  const address = await mail.listen({ port: 0 });
  t.after(() => address.close());
  const client = new PostryClient({ baseUrl: `http://127.0.0.1:${address.port}`, apiKey: key.secret });
  const sent = await client.send({ from: 'sender@example.test', to: ['reader@example.test'], subject: 'API', text: 'works' }, { idempotencyKey: 'http-1' });
  assert.equal(sent.status, 'captured_local');
  const listed = await client.listMessages();
  assert.equal(listed.data.length, 1);
  assert.equal(listed.data[0].id, sent.id);
  assert.throws(() => new PostryClient({ baseUrl: 'http://example.com', apiKey: key.secret }), /loopback/);
});
