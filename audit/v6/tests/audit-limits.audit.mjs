// Phase E, delivery 1: audit trail, per-key restrictions and the limit on failed sign-ins.
import assert from 'node:assert/strict';
import test from 'node:test';
import { both } from '../../v5/tests/helpers.mjs';
import { discard } from '../../../test/scratch.js';

const mail = { from: 'ana@a.test', to: ['to@dest.example'], subject: 'secret subject', text: 'secret body' };
// Project `a` is the one that owns a.test; its key is the only one with a verified domain.
const projectOf = async (env, query, restrictions) => {
  const [{ tenant_id: tenantId, project_id: projectId }] = await env.query(query);
  return { tenantId, projectId, ...await env.store.createApiKey({ tenantId, projectId, name: 'narrow', ...restrictions }) };
};
const ownerQuery = (backend) => {
  const prefix = backend === 'postgres' ? 'postry_' : '';
  return `SELECT tenant_id,project_id FROM ${prefix}verified_domains WHERE domain='a.test'`;
};

both(test, 'actions, content reads and refusals are recorded without content', async (t, start, backend) => {
  const env = await start({});
  const { store, key: apiKey } = env;
  const { id } = await store.send({ apiKey, ...mail });
  await store.getMessage({ apiKey, id });
  await assert.rejects(async () => store.send({ apiKey, ...mail, from: 'x@not-mine.test' }), /not been verified/);
  await assert.rejects(async () => store.getMessage({ apiKey: env.otherKey, id }), /not found/);
  await store.addSuppression({ apiKey, address: 'gone@dest.example' });
  const events = await store.listAuditEvents({ apiKey });
  const seen = events.map((event) => `${event.action}:${event.outcome}`);
  for (const expected of ['send:ok', 'getMessage:ok', 'send:denied', 'addSuppression:ok']) assert.ok(seen.includes(expected), expected);
  assert.equal(events.find((event) => event.action === 'getMessage').target, id);
  assert.ok(events.find((event) => event.action === 'send').keyId);
  assert.ok(!JSON.stringify(events).includes('secret '));
  const others = await store.listAuditEvents({ apiKey: env.otherKey });
  assert.deepEqual(others.filter((event) => event.action !== 'createApiKey').map((event) => [event.action, event.target, event.outcome]), [['getMessage', id, 'failed']]);
  const [first] = await store.listAuditEvents({ apiKey, limit: 1 });
  const next = await store.listAuditEvents({ apiKey, limit: 1, before: new Date(first.createdAt).toISOString(), beforeId: first.id });
  assert.notEqual(next[0].id, first.id);
  const reader = await projectOf(env, ownerQuery(backend), { scopes: ['read'] });
  await assert.rejects(async () => store.listAuditEvents({ apiKey: reader.secret }), /manage scope/);
  await store.rotateApiKey({ tenantId: reader.tenantId, projectId: reader.projectId, keyId: reader.id });
  const after = await store.listAuditEvents({ apiKey });
  assert.ok(after.some((event) => event.action === 'rotateApiKey' && event.target === reader.id && event.keyId === null));
  assert.ok(!JSON.stringify(after).includes('ptry_'));
});

both(test, 'a key narrowed to some senders cannot send, send a draft or replay as another', async (t, start, backend) => {
  const env = await start({});
  const { store } = env;
  const narrow = await projectOf(env, ownerQuery(backend), { allowedSenders: ['Ana@a.test'] });
  const apiKey = narrow.secret;
  assert.equal((await store.send({ apiKey, ...mail })).duplicate, false);
  await assert.rejects(async () => store.send({ apiKey, ...mail, from: 'bob@a.test' }), /may not send from/);
  const draft = await store.saveDraft({ apiKey: env.key, ...mail, from: 'bob@a.test' });
  await assert.rejects(async () => store.sendDraft({ apiKey, id: draft.id }), /may not send from/);
  const other = await store.send({ apiKey: env.key, ...mail, from: 'bob@a.test' });
  const prefix = backend === 'postgres' ? 'postry_' : '';
  await env.query(`UPDATE ${prefix}messages SET status='failed'${backend === 'postgres' ? '' : ' RETURNING id'}`);
  await assert.rejects(async () => store.replay({ apiKey, id: other.id }), /may not send from/);
  const rotated = await store.rotateApiKey({ tenantId: narrow.tenantId, projectId: narrow.projectId, keyId: narrow.id });
  await assert.rejects(async () => store.send({ apiKey: rotated.secret, ...mail, from: 'bob@a.test' }), /may not send from/);
  const byDomain = await projectOf(env, ownerQuery(backend), { allowedSenders: ['@a.test'] });
  assert.equal((await store.send({ apiKey: byDomain.secret, ...mail, from: 'bob@a.test' })).duplicate, false);
  for (const bad of [{ allowedSenders: [] }, { allowedSenders: ['nobody'] }, { allowedIps: ['10.0.0.0/33'] }, { allowedIps: ['host'] }]) {
    await assert.rejects(async () => projectOf(env, ownerQuery(backend), bad), /allowed/);
  }
});

both(test, 'over HTTP a key works only from its addresses and repeated failures are slowed down', async (t, start, backend) => {
  const env = await start({});
  const elsewhere = await projectOf(env, ownerQuery(backend), { allowedIps: ['203.0.113.0/24'] });
  const here = await projectOf(env, ownerQuery(backend), { allowedIps: ['127.0.0.0/8', '::1'] });
  const server = await env.store.listen({ maxAuthFailuresPerMinute: 3 });
  const call = async (secret, path = 'messages', init = {}) => (await fetch(`http://127.0.0.1:${server.port}/api/v1/${path}`, { ...init, headers: { authorization: `Bearer ${secret}` } })).status;
  assert.equal(await call(here.secret), 200);
  assert.equal(await call(here.secret, 'audit-events'), 200);
  assert.equal(await call(elsewhere.secret), 401);
  assert.equal(await call(elsewhere.secret, 'messages', { method: 'POST', body: '{}' }), 401);
  assert.equal(await call('ptry_nothing_like_a_real_key_0000'), 401);
  assert.equal(await call(here.secret), 429);
  assert.equal(await call(here.secret, 'health'), 200);
});

test('the restriction columns are added to an existing database and keys keep working', async (t) => {
  const { mkdtemp, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { Postry } = await import('../../../src/index.js');
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-up-'));
  discard(dataDir);
  let engine = await Postry.create({ dataDir });
  const tenant = engine.createTenant({ name: 'a' });
  const project = engine.createProject({ tenantId: tenant.id, name: 'a' });
  const { secret } = engine.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'a' });
  engine.db.exec('ALTER TABLE api_keys DROP COLUMN restrictions_json; DROP TABLE audit_events; DELETE FROM schema_migrations WHERE version=14');
  await engine.close();
  engine = await Postry.create({ dataDir });
  t.after(() => engine.close());
  assert.deepEqual(engine.listDomains({ apiKey: secret }), []);
  assert.deepEqual(engine.listAuditEvents({ apiKey: secret }), []);
});
