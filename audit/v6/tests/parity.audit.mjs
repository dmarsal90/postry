// The same calls must behave the same on both storage backends.
import assert from 'node:assert/strict';
import test from 'node:test';
import { both, connectionString } from '../../v5/tests/helpers.mjs';

const results = {};

const shape = (value) => (Array.isArray(value) ? [value.length ? shape(value[0]) : 'empty'] : value && typeof value === 'object' && !(value instanceof Date)
  ? Object.keys(value).filter((key) => value[key] !== undefined).sort().map((key) => `${key}:${value[key] === null ? 'null' : value[key] instanceof Date ? 'Date' : typeof value[key]}`).join(' ') : typeof value);
const outcome = async (work) => {
  try { return shape(await work()); } catch (error) { return `ERR ${error.statusCode ?? error.constructor.name} ${error.message}`; }
};

both(test, 'parity', async (t, start, backend) => {
  const env = await start();
  const { store } = env;
  const apiKey = env.key;
  const out = {};
  const record = async (name, work) => { out[name] = await outcome(work); };
  const message = { apiKey, from: 'a@a.test', to: ['b@a.test'], subject: 's', text: 't' };
  await record('createTenant', async () => { const { id, name } = await store.createTenant({ name: 'x' }); return { id, name }; });
  await record('createTenant empty', () => store.createTenant({ name: '' }));
  await record('createProject unknown tenant', () => store.createProject({ tenantId: 'nope', name: 'p' }));
  await record('createProject local', () => store.createProject({ tenantId: 'local', name: 'p' }));
  await record('createApiKey bad', () => store.createApiKey({ tenantId: 'nope', projectId: 'nope', name: 'k' }));
  await record('createDomain', () => store.createDomain({ apiKey, domain: 'new.test' }));
  await record('createDomain again', () => store.createDomain({ apiKey, domain: 'new.test' }));
  await record('verifyDomain missing', () => store.verifyDomain({ apiKey, domain: 'ghost.test' }));
  await record('listDomains', () => store.listDomains({ apiKey }));
  await record('listDomains no key', () => store.listDomains({}));
  const box = await store.createMailbox({ apiKey, address: 'box@a.test' });
  out.createMailbox = shape(box);
  await record('createMailbox foreign tenantId', () => store.createMailbox({ apiKey, address: 'other@a.test', tenantId: 'someone-else' }));
  await record('createMailbox duplicate', () => store.createMailbox({ apiKey, address: 'box@a.test' }));
  await record('createAlias', () => store.createAlias({ apiKey, mailboxId: box.id, address: 'alias@a.test' }));
  await record('createAlias missing box', () => store.createAlias({ apiKey, mailboxId: '00000000-0000-0000-0000-000000000000', address: 'z@a.test' }));
  await record('listMailboxes', () => store.listMailboxes({ apiKey }));
  await record('listMailboxes bad limit', () => store.listMailboxes({ apiKey, limit: 0 }));
  const draft = await store.saveDraft({ apiKey, from: 'a@a.test', to: ['box@a.test'], subject: 'd', text: 'd' });
  out.saveDraft = shape(draft);
  await record('getDraft', () => store.getDraft({ apiKey, id: draft.id }));
  await record('listDrafts', () => store.listDrafts({ apiKey }));
  await record('saveTemplate', () => store.saveTemplate({ apiKey, name: 'n', subject: 's', text: 't' }));
  await record('renderTemplate', () => store.renderTemplate({ apiKey, name: 'n' }));
  await record('sendDraft', () => store.sendDraft({ apiKey, id: draft.id }));
  const sent = await store.send(message);
  out.send = shape(sent);
  await record('send unverified sender', () => store.send({ ...message, from: 'a@ghost.example' }));
  await record('send bad idempotency and unverified', () => store.send({ ...message, from: 'a@ghost.example', idempotencyKey: 'a\nb' }));
  await record('getMessage', () => store.getMessage({ apiKey, id: sent.id }));
  await record('listMessages', () => store.listMessages({ apiKey }));
  await record('queueStats queued', () => store.queueStats({ apiKey }));
  await env.worker();
  await env.worker();
  await record('queueStats done', async () => ({ statuses: Object.keys(await store.queueStats({ apiKey })).sort().join(',') }));
  out.statuses = Object.keys(await store.queueStats({ apiKey })).sort().join(',');
  await record('listMailboxMessages', () => store.listMailboxMessages({ apiKey, mailboxId: box.id }));
  await record('listThreads', () => store.listThreads({ apiKey, mailboxId: box.id }));
  await record('listEvents', () => store.listEvents({ apiKey }));
  await record('resolveDelivery certain', () => store.resolveDelivery({ apiKey, id: sent.id, action: 'retry' }));
  await record('resolveDelivery bad', () => store.resolveDelivery({ apiKey, id: sent.id, action: 'no' }));
  await record('purge', () => store.purge({ apiKey, before: '2000-01-01T00:00:00Z' }));
  await record('purge without before', () => store.purge({ apiKey }));
  await record('reencrypt', () => store.reencrypt());
  await record('dispatchEvents', () => store.dispatchEvents());
  await record('revalidateDomains', () => store.revalidateDomains());
  await record('deleteTemplate missing', () => store.deleteTemplate({ apiKey, name: 'ghost' }));
  await record('deleteMailbox', () => store.deleteMailbox({ apiKey, id: box.id }));
  results[backend] = out;
});

// Known differences, described in audit/v6/ARCHITECTURE_REPORT.md. Changing either one breaks callers or needs a migration.
const comparable = (out) => JSON.parse(JSON.stringify({ ...out, statuses: undefined })
  .replaceAll(':Date', ':string').replace(' deliveredAt:null', ''));

test('both backends answer alike', { skip: connectionString ? false : 'no PostgreSQL' }, () => {
  assert.deepEqual(comparable(results.postgres), comparable(results.sqlite));
  assert.deepEqual([results.sqlite.statuses, results.postgres.statuses], ['completed_local_capture', 'completed']);
});
