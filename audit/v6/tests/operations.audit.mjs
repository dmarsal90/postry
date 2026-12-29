// Phase F, delivery 1: message, delivery, key, metrics and readiness endpoints.
import assert from 'node:assert/strict';
import test from 'node:test';
import { PostryClient } from '../../../src/client.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { message, sink } from '../../v2/tests/helpers.mjs';
import { both } from '../../v5/tests/helpers.mjs';

test('closing a PostgreSQL store twice is harmless', async () => {
  // No server is needed: nothing connects before the first query.
  const store = new PostgresStore({ connectionString: 'postgres://postgres@127.0.0.1:1/none' });
  await Promise.all([store.close(), store.close()]);
  await store.close();
});

const call = (work) => new Promise((resolve) => resolve(work()));

async function setup(t, start) {
  const next = await sink(t);
  const env = await start({ smtpTransport: { host: '127.0.0.1', port: next.port, retryDelayMs: 0 } });
  const server = await env.store.listen();
  const base = `http://127.0.0.1:${server.port}`;
  const http = (path, { key = env.key, ...options } = {}) => fetch(`${base}/api/v1/${path}`, { ...options, headers: key ? { authorization: `Bearer ${key}` } : {} });
  return { ...env, http, client: new PostryClient({ baseUrl: base, apiKey: env.key }) };
}

both(test, 'a message, its events and its recipients are read within their project', async (t, start) => {
  const { store, key, otherKey, client, http } = await setup(t, start);
  const sent = await store.send(message(key, { to: ['one@remote.test', 'two@remote.test'] }));
  await store.deliverNext();
  assert.equal((await client.getMessage(sent.id)).status, 'accepted_by_smtp');
  const events = (await client.listMessageEvents(sent.id)).data;
  assert.ok(events.some((event) => event.type === 'delivery.accepted'));
  const first = (await client.listDeliveries({ limit: 1 })).data;
  const rest = (await client.listDeliveries({ before: first[0].updatedAt, beforeId: first[0].id })).data;
  assert.deepEqual([...first, ...rest].map((row) => row.recipient).sort(), ['one@remote.test', 'two@remote.test']);
  assert.deepEqual((await client.listDeliveries({ status: 'bounced' })).data, []);
  for (const path of [`messages/${sent.id}`, `messages/${sent.id}/events`, 'messages/nope/events']) assert.equal((await http(path, { key: otherKey })).status, 404);
  assert.deepEqual(await (await http('deliveries', { key: otherKey })).json(), { data: [] });
});

both(test, 'keys are managed only by a full key, stay in their project and leave a trail', async (t, start) => {
  const { store, key, otherKey, client, http } = await setup(t, start);
  const narrow = await client.createKey({ name: 'reader', scopes: ['read'] });
  const restricted = await client.createKey({ name: 'office', allowedIps: ['127.0.0.1'] });
  const temporary = await client.createKey({ name: 'temporary', expiresAt: new Date(Date.now() + 60_000).toISOString() });
  for (const limited of [narrow, restricted, temporary]) {
    await assert.rejects(async () => store.issueKey({ apiKey: limited.secret, name: 'more' }), { statusCode: 403 });
  }
  const listed = (await client.listKeys()).data;
  assert.ok(listed.length >= 4 && listed.every((row) => !('secret' in row) && !('digest' in row)));
  assert.deepEqual(listed.find((row) => row.id === restricted.id).allowedIps, ['127.0.0.1']);
  const next = await client.rotateKey(narrow.id);
  assert.equal((await http('keys', { key: narrow.secret })).status, 401);
  assert.deepEqual(next.scopes, ['read']);
  assert.equal((await http(`keys/${next.id}`, { method: 'DELETE', key: otherKey })).status, 404);
  assert.deepEqual(await client.revokeKey(next.id), { revoked: true });
  const actions = (await store.listAuditEvents({ apiKey: key, limit: 100 })).map((row) => row.action);
  for (const action of ['issueKey', 'rotateKey', 'revokeKey']) assert.ok(actions.includes(action), action);
});

both(test, 'a replay is recorded with the key that asked for it', async (t, start) => {
  const env = await start({ smtpTransport: { host: '127.0.0.1', port: (await sink(t, { rcpt: '550 no' })).port, retryDelayMs: 0 } });
  const sent = await env.store.send(message(env.key));
  await env.store.deliverNext();
  await env.store.removeSuppression({ apiKey: env.key, address: 'r@remote.test' });
  await env.store.replay({ apiKey: env.key, id: sent.id });
  const [entry] = (await env.store.listAuditEvents({ apiKey: env.key, limit: 100 })).filter((row) => row.action === 'replay');
  assert.ok(entry.keyId);
  assert.equal(entry.target, sent.id);
});

both(test, 'readiness needs no key; metrics need one and count only the own project', async (t, start) => {
  const { store, key, otherKey, http } = await setup(t, start);
  assert.deepEqual(await (await http('ready', { key: null })).json(), { status: 'ready' });
  assert.equal((await http('metrics', { key: null })).status, 401);
  await store.send(message(key));
  const own = await http('metrics');
  assert.match(own.headers.get('content-type'), /^text\/plain/);
  assert.match(await own.text(), /^postry_queue_jobs\{status="queued"\} 1$/m);
  assert.doesNotMatch(await (await http('metrics', { key: otherKey })).text(), /status=/);
  assert.equal((await http('providers')).status, 200);
  await call(() => store.close());
  await assert.rejects(call(() => store.ready()));
});
