// Phase F, delivery 2: HTTPS webhook destinations per project.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { destinationUrl, sendToDestination, verifyWebhookSignature } from '../../../src/webhook.js';
import { both } from '../../v5/tests/helpers.mjs';

const call = (work) => new Promise((resolve) => resolve(work()));
const tls = mkdtempSync(join(tmpdir(), 'postry-hook-'));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
  '-keyout', join(tls, 'key.pem'), '-out', join(tls, 'cert.pem')], { stdio: 'ignore' });
const key = readFileSync(join(tls, 'key.pem'), 'utf8');
const cert = readFileSync(join(tls, 'cert.pem'), 'utf8');
test.after(() => rmSync(tls, { recursive: true, force: true }));

async function receiver(t) {
  const hook = { received: [], pings: 0, status: 204, location: undefined, echo: true, delay: 0 };
  const server = createServer({ key, cert }, async (request, response) => {
    let body = '';
    for await (const chunk of request) body += chunk;
    const { type, challenge } = JSON.parse(body);
    if (type === 'webhook.verification') { hook.pings += 1; return response.writeHead(200).end(hook.echo ? challenge : 'hello'); }
    hook.received.push({ path: request.url, headers: request.headers, body });
    if (hook.delay) await new Promise((resolve) => setTimeout(resolve, hook.delay));
    response.writeHead(hook.status, hook.location ? { location: hook.location } : {}).end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  hook.url = `https://127.0.0.1:${server.address().port}/hook`;
  return hook;
}

const signed = (secret, { headers, body }) => verifyWebhookSignature({ secret, body, timestamp: headers['x-postry-timestamp'], signature: headers['x-postry-signature'] });
const options = { webhookDestinations: { allowPrivate: true, ca: cert } };
// Sends and processes one message, which records one event on SQLite and two on PostgreSQL.
const eventsPerMessage = (backend) => (backend === 'postgres' ? 2 : 1);
async function send(store, apiKey, idempotencyKey) {
  await store.send({ apiKey, from: 'me@a.test', to: ['you@a.test'], subject: 'hi', text: 'secret body', idempotencyKey });
  if (!store.claimMessage) return store.processNext();
  const job = await store.claimMessage();
  return store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
}

test('only public https destinations are accepted or contacted', async (t) => {
  for (const bad of ['http://example.com', 'https://user:pw@example.com', 'https://example.com/#x', 'ftp://x', '', 7, `https://example.com/${'a'.repeat(3000)}`]) assert.throws(() => destinationUrl(bad), /url/);
  const hook = await receiver(t);
  const secrets = { current: 'x'.repeat(32) };
  for (const url of [hook.url, hook.url.replace('127.0.0.1', 'localhost'), 'https://[::1]/', 'https://169.254.169.254/', 'https://[::ffff:10.0.0.1]/']) {
    assert.deepEqual(await sendToDestination(url, secrets, 'id', '{}', { ca: cert }), { ok: false, code: null });
  }
  assert.equal(hook.received.length, 0);
  // An untrusted certificate is refused even when private addresses are allowed.
  assert.deepEqual(await sendToDestination(hook.url, secrets, 'id', '{}', { allowPrivate: true }), { ok: false, code: null });
  hook.status = 302;
  hook.location = `${hook.url}/elsewhere`;
  assert.deepEqual(await sendToDestination(hook.url, secrets, 'id', '{}', { allowPrivate: true, ca: cert }), { ok: false, code: 302 });
  assert.equal(hook.received.length, 1);
});

both(test, 'every destination gets each event of its project, signed, and keeps it across a restart', async (t, start, backend) => {
  const env = await start(options);
  const per = eventsPerMessage(backend);
  const first = await receiver(t);
  const second = await receiver(t);
  const a = await env.store.createWebhook({ apiKey: env.key, url: first.url });
  await env.store.createWebhook({ apiKey: env.key, url: second.url });
  await env.store.createWebhook({ apiKey: env.otherKey, url: first.url });
  await assert.rejects(call(() => env.store.createWebhook({ apiKey: env.key, url: first.url })), /already/);
  assert.equal((await env.store.listWebhooks({ apiKey: env.key })).length, 2);
  for (const action of ['rotateWebhookSecret', 'deleteWebhook', 'listWebhookDeliveries']) {
    await assert.rejects(call(() => env.store[action]({ apiKey: env.otherKey, id: a.id })), /not found/);
  }
  await send(env.store, env.key, 'one');
  const store = await env.reopen(options);
  assert.equal(await store.dispatchEvents({ nowMs: Date.now() + 1000 }), 2 * per);
  assert.deepEqual([first.received.length, second.received.length], [per, per]);
  assert.ok(signed(a.secret, first.received[0]));
  assert.ok(!first.received[0].body.includes('secret body'));
  assert.equal(await store.dispatchEvents({ nowMs: Date.now() + 1000 }), 0);

  const rotated = await store.rotateWebhookSecret({ apiKey: env.key, id: a.id });
  await send(store, env.key, 'two');
  await store.dispatchEvents({ nowMs: Date.now() + 1000 });
  const [latest] = first.received.slice(-1);
  assert.ok(signed(a.secret, latest) && signed(rotated.secret, latest));
  assert.ok(!signed('x'.repeat(32), latest));
  assert.equal((await store.metrics({ apiKey: env.key })).webhookDeliveries.sent, 4 * per);

  await store.deleteWebhook({ apiKey: env.key, id: a.id });
  await send(store, env.key, 'three');
  await store.dispatchEvents({ nowMs: Date.now() + 1000 });
  assert.equal(first.received.length, 2 * per);
});

both(test, 'a failing destination is retried, then parked until someone retries it', async (t, start, backend) => {
  const env = await start(options);
  const per = eventsPerMessage(backend);
  const hook = await receiver(t);
  hook.status = 500;
  const { id } = await env.store.createWebhook({ apiKey: env.key, url: hook.url });
  await send(env.store, env.key, 'one');
  let nowMs = Date.now() + 1000;
  assert.equal(await env.store.dispatchEvents({ nowMs }), 0);
  await env.store.dispatchEvents({ nowMs: nowMs + 1000 });
  assert.equal(hook.received.length, per);
  for (let attempt = 2; attempt <= 9; attempt += 1) await env.store.dispatchEvents({ nowMs: nowMs += 7 * 60 * 60 * 1000 });
  assert.equal(hook.received.length, 8 * per);
  const [dead] = await env.store.listWebhookDeliveries({ apiKey: env.key, id, status: 'failed' });
  assert.deepEqual([dead.attempts, dead.responseCode], [8, 500]);
  hook.status = 200;
  await env.store.retryWebhookDelivery({ apiKey: env.key, id, eventId: dead.id });
  await assert.rejects(call(() => env.store.retryWebhookDelivery({ apiKey: env.key, id, eventId: dead.id })), /not found/);
  assert.equal(await env.store.dispatchEvents({ nowMs: Date.now() + 1000 }), 1);
});

both(test, 'the stored secret is sealed when encryption is on', async (t, start, backend) => {
  const env = await start({ ...options, encryption: { activeKey: 'k1', keys: { k1: Buffer.alloc(32, 1) } } });
  const hook = await receiver(t);
  const { secret } = await env.store.createWebhook({ apiKey: env.key, url: hook.url });
  const [row] = await env.query(`SELECT secret FROM ${backend === 'postgres' ? 'postry_webhooks' : 'webhooks'}`);
  assert.ok(!row.secret.includes(secret));
  await send(env.store, env.key, 'one');
  assert.equal(await env.store.dispatchEvents({ nowMs: Date.now() + 1000 }), eventsPerMessage(backend));
  assert.ok(signed(secret, hook.received[0]));
});

both(test, 'a destination is stored only if it answers the challenge, and verifications are limited', async (t, start) => {
  const env = await start(options);
  const hook = await receiver(t);
  hook.echo = false;
  for (let attempt = 0; attempt < 10; attempt += 1) await assert.rejects(env.store.createWebhook({ apiKey: env.key, url: `${hook.url}/${attempt}` }), /challenge/);
  await assert.rejects(env.store.createWebhook({ apiKey: env.key, url: hook.url }), /too many/);
  assert.equal(hook.pings, 10);
  assert.equal((await env.store.listWebhooks({ apiKey: env.key })).length, 0);
});

both(test, 'a temporary key cannot leave a destination behind', async (t, start) => {
  const env = await start(options);
  const hook = await receiver(t);
  const temporary = await env.store.issueKey({ apiKey: env.key, name: 'short', scopes: ['read', 'send', 'manage'], expiresAt: new Date(Date.now() + 60_000).toISOString() });
  await assert.rejects(call(() => env.store.createWebhook({ apiKey: temporary.secret, url: hook.url })), /unrestricted key/);
  const { id } = await env.store.createWebhook({ apiKey: env.key, url: hook.url });
  for (const action of ['rotateWebhookSecret', 'deleteWebhook']) await assert.rejects(call(() => env.store[action]({ apiKey: temporary.secret, id })), /unrestricted key/);
  assert.equal(hook.pings, 1);
});

both(test, 'a slow destination delays neither the mail worker nor another destination', async (t, start) => {
  const env = await start(options);
  const slow = await receiver(t);
  const quick = await receiver(t);
  await env.store.createWebhook({ apiKey: env.key, url: slow.url });
  await env.store.createWebhook({ apiKey: env.key, url: quick.url });
  slow.delay = 3000;
  const worker = env.store.startWorker({ pollIntervalMs: 20 });
  const started = Date.now();
  for (let index = 0; index < 8; index += 1) await env.store.send({ apiKey: env.key, from: 'me@a.test', to: ['you@a.test'], subject: 'hi', text: 'x', idempotencyKey: `m${index}` });
  const sent = async () => (await env.store.listMessages({ apiKey: env.key })).filter((item) => item.status === 'captured_local').length;
  while ((await sent() < 8 || quick.received.length < 8) && Date.now() - started < 2500) await new Promise((resolve) => setTimeout(resolve, 20));
  assert.equal(await sent(), 8);
  assert.ok(quick.received.length >= 8, `quick destination got ${quick.received.length}`);
  assert.ok(slow.received.length >= 1 && slow.received.length <= 5, `slow destination got ${slow.received.length} at once`);
  await worker.close();
});
