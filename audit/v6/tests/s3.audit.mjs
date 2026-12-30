// M23: attachments in an S3 compatible store, wired into the command line. Loopback only.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { PostgresStore } from '../../../src/postgres-store.js';
import { S3ObjectStore } from '../../../src/s3-object-store.js';
import { LocalBlobStore } from '../../../src/attachments.js';
import { loadConfig } from '../../../bin/config.js';
import { message, sink } from '../../v2/tests/helpers.mjs';
import { discard } from '../../../test/scratch.js';

const bin = fileURLToPath(new URL('../../../bin/postry.js', import.meta.url));
const run = (args, env = {}) => new Promise((resolve) => execFile(process.execPath, [bin, ...args], { env: { ...process.env, ...env }, timeout: 60_000 },
  (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })));

function workspace(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ps3-'));
  discard(dir);
  return dir;
}

const credentials = { POSTRY_S3_ACCESS_KEY_ID: 'postry_ci', POSTRY_S3_SECRET_ACCESS_KEY: 'postry_ci_password' };
const section = (endpoint) => ({ endpoint, bucket: 'postry-test', accessKeyIdEnv: 'POSTRY_S3_ACCESS_KEY_ID', secretAccessKeyEnv: 'POSTRY_S3_SECRET_ACCESS_KEY' });
function configured(t, s3, extra = {}) {
  const path = join(workspace(t), 'postry.json');
  writeFileSync(path, JSON.stringify({ s3, ...extra }));
  return path;
}

test('the s3 section is strict, takes secrets from the environment and only fits PostgreSQL', async (t) => {
  const endpoint = 'http://127.0.0.1:9';
  const path = configured(t, section(endpoint));
  assert.ok(loadConfig(path, credentials).attachmentStore instanceof S3ObjectStore);
  assert.throws(() => loadConfig(path, {}), /s3.accessKeyIdEnv is not set/);
  assert.throws(() => loadConfig(configured(t, { ...section(endpoint), secretAccessKey: 'x' }), credentials), /unknown key/);
  assert.throws(() => loadConfig(configured(t, section('http://storage.example.test')), credentials), /HTTPS/);
  assert.match((await run(['queue', '--config', path], credentials)).stderr, /only to the postgres backend/);
  const valid = await run(['config', 'validate', '--config', configured(t, section(endpoint), { backend: 'postgres' })], credentials);
  assert.equal(JSON.parse(valid.stdout).attachments, 's3');
  assert.ok(!valid.stdout.includes(credentials.POSTRY_S3_SECRET_ACCESS_KEY));
});

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const endpoint = process.env.POSTRY_TEST_S3_ENDPOINT;

async function account(t, attachmentStore, options = {}) {
  const store = new PostgresStore({ connectionString, attachmentStore, ...options });
  t.after(() => store.close());
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  await store.pool.query('TRUNCATE postry_mailbox_addresses, postry_smtp_rate_limits');
  const tenant = await store.createTenant({ name: 's3' });
  const project = await store.createProject({ tenantId: tenant.id, name: 's3' });
  const { secret } = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 's3' });
  await store.createDomain({ apiKey: secret, domain: 'a.test' });
  await store.pool.query('UPDATE postry_verified_domains SET verified_at=now()');
  const send = () => store.send(message(secret, { attachments: [{ filename: 'a.txt', contentType: 'text/plain', content: Buffer.from('attachment-marker') }] }));
  const age = () => store.pool.query("UPDATE postry_messages SET status='captured_local', created_at=now() - interval '40 days'");
  const objects = async () => (await store.pool.query('SELECT id AS key,tenant_id AS "tenantId",project_id AS "projectId" FROM postry_attachments')).rows;
  return { store, tenantId: tenant.id, projectId: project.id, secret, send, age, objects };
}

test('a signed request is accepted by a real server and a wrong secret is not', { skip: endpoint ? false : 'no S3 server' }, async () => {
  const options = { endpoint, bucket: 'postry-test', accessKeyId: credentials.POSTRY_S3_ACCESS_KEY_ID, secretAccessKey: credentials.POSTRY_S3_SECRET_ACCESS_KEY };
  const s3 = new S3ObjectStore(options);
  const object = { tenantId: 't', projectId: 'p', key: randomUUID() };
  await s3.put(object, Buffer.from('body'));
  assert.equal((await s3.get(object)).body.toString(), 'body');
  for (const attempt of [(wrong) => wrong.get(object), (wrong) => wrong.put(object, 'other'), (wrong) => wrong.delete(object)]) {
    await assert.rejects(attempt(new S3ObjectStore({ ...options, secretAccessKey: 'wrong' })), { statusCode: 502, upstreamStatus: 403 });
  }
  assert.equal((await s3.get(object)).body.toString(), 'body');
  await s3.delete(object);
  await assert.rejects(s3.get(object), { upstreamStatus: 404 });
});

test('the CLI exports and purges attachments held in S3', { skip: connectionString && endpoint ? false : 'no PostgreSQL or no S3 server' }, async (t) => {
  const config = configured(t, section(endpoint), { backend: 'postgres' });
  const s3 = loadConfig(config, credentials).attachmentStore;
  const { tenantId, projectId, secret, send, age, objects } = await account(t, s3);
  await send();
  await age();
  const [object] = await objects();
  const env = { ...credentials, POSTRY_DATABASE_URL: connectionString, POSTRY_API_KEY: secret };

  const out = join(workspace(t), 'export.ndjson');
  const exported = await run(['export', '--tenant', tenantId, '--project', projectId, '--out', out, '--config', config], env);
  assert.equal(exported.code, 0, exported.stderr);
  assert.ok(readFileSync(out, 'utf8').includes(Buffer.from('attachment-marker').toString('base64')));

  const purged = await run(['purge', '--older-than-days', '30', '--config', config], env);
  assert.equal(purged.code, 0, purged.stderr);
  assert.equal(JSON.parse(purged.stdout).messages, 1);
  await assert.rejects(async () => s3.get(object), { upstreamStatus: 404 });
});

test('postgres: one object that cannot be deleted does not leave the others behind', { skip: connectionString ? false : 'no PostgreSQL' }, async (t) => {
  const local = new LocalBlobStore(join(workspace(t), 'blobs'));
  let calls = 0;
  const flaky = { put: (...args) => local.put(...args), get: (...args) => local.get(...args),
    delete: (object) => { calls += 1; if (calls === 1) throw new Error('unreachable'); return local.delete(object); } };
  const { store, secret, send, age } = await account(t, flaky);
  await send();
  await send();
  await age();
  await assert.rejects(store.purge({ apiKey: secret, before: new Date().toISOString() }), /1 attachment objects could not be deleted/);
  assert.equal(calls, 2);
});

test('postgres: a store that does not answer defers the delivery, a missing object still bounces it', { skip: connectionString ? false : 'no PostgreSQL' }, async (t) => {
  const smtp = await sink(t);
  const local = new LocalBlobStore(join(workspace(t), 'blobs'));
  let down = false;
  const flaky = { put: (...args) => local.put(...args), delete: (...args) => local.delete(...args),
    get: (...args) => { if (down) throw Object.assign(new Error('S3 GET failed'), { statusCode: 502, upstreamStatus: 503 }); return local.get(...args); } };
  const { store, secret, send, objects } = await account(t, flaky, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });

  const sent = await send();
  down = true;
  const deferred = await store.deliverNext();
  assert.equal(deferred.status, 'queued');
  assert.equal(deferred.errorCode, 'ATTACHMENT_STORE_UNREACHABLE');
  assert.equal(smtp.received.length, 0);
  await assert.rejects(store.getAttachment({ apiKey: secret, id: sent.id, index: 0 }), { statusCode: 503 });
  down = false;
  await store.pool.query('UPDATE postry_jobs SET available_at=clock_timestamp()');
  assert.equal((await store.deliverNext()).status, 'accepted_by_smtp');
  assert.equal(smtp.received.length, 1);

  await send();
  for (const object of await objects()) local.delete(object);
  assert.equal((await store.deliverNext()).status, 'bounced');
});
