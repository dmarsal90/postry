// Phase E, delivery 2: read state, folders, labels, search, reply and forward. Loopback only.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LocalBlobStore } from '../../../src/attachments.js';
import test from 'node:test';
import { deliver } from '../../v2/tests/helpers.mjs';
import { both } from '../../v5/tests/helpers.mjs';

const mail = (headers, body = 'hello') => [...headers, '', body].join('\r\n');
const WITH_FILE = mail(['From: Bea <bea@remote.test>', 'To: in@a.test, carl@remote.test', 'Cc: dora@remote.test', 'Subject: Informe de AÑO',
  'Message-ID: <one@remote.test>', 'References: <zero@remote.test>', 'Content-Type: multipart/mixed; boundary=b'],
['--b', 'Content-Type: text/plain; charset=utf-8', '', 'see the file', '--b', 'Content-Type: text/plain', 'Content-Disposition: attachment; filename=a.txt', '', 'FILE',
  '--b', 'Content-Type: message/rfc822', 'Content-Disposition: attachment; filename="../old.eml"', '', 'Subject: old', '', 'x', '--b--'].join('\r\n'));

async function received(t, start, backend, messages = [WITH_FILE, mail(['From: eve@other.test', 'To: in@a.test', 'Subject: offer'])]) {
  const files = await mkdtemp(join(tmpdir(), 'postry-files-'));
  t.after(() => rm(files, { recursive: true, force: true }));
  const env = await start(backend === 'postgres' ? { attachmentStore: new LocalBlobStore(files) } : {});
  const box = await env.store.createMailbox({ apiKey: env.key, address: 'in@a.test' });
  const smtp = await env.store.listenSmtp();
  for (const data of messages) assert.match(await deliver(smtp.port, { from: 'bounce@remote.test', to: ['in@a.test'], data }), /^250/);
  const list = async (filters = {}) => (await env.store.listMailboxMessages({ apiKey: env.key, mailboxId: box.id, ...filters })).map((item) => item.subject).toSorted();
  const byId = async (subject) => (await env.store.listMailboxMessages({ apiKey: env.key, mailboxId: box.id, subject })).at(0).id;
  return { ...env, box, list, byId };
}

both(test, 'messages are read, filed, labelled and searched', async (t, start, backend) => {
  const { store, key, otherKey, box, list, byId } = await received(t, start, backend);
  const id = await byId('informe');
  const first = await store.getInboundMessage({ apiKey: key, id });
  assert.deepEqual([first.read, first.folder, first.labels, first.headerFrom, first.from], [false, 'inbox', [], 'bea@remote.test', 'bounce@remote.test']);
  const changed = await store.updateInboundMessage({ apiKey: key, id, read: true, folder: 'work', labels: ['q4', 'q4', 'urgent'] });
  assert.deepEqual([changed.read, changed.folder, changed.labels], [true, 'work', ['q4', 'urgent']]);
  assert.deepEqual(await list({ unread: true }), ['offer']);
  assert.deepEqual(await list({ unread: false }), ['Informe de AÑO']);
  assert.deepEqual(await list({ folder: 'inbox' }), ['offer']);
  assert.deepEqual(await list({ label: 'urgent' }), ['Informe de AÑO']);
  assert.deepEqual(await list({ label: 'urgen' }), []);
  assert.deepEqual(await list({ subject: 'año' }), ['Informe de AÑO']);
  assert.deepEqual(await list({ from: 'BEA@' }), ['Informe de AÑO']);
  assert.deepEqual(await list({ from: 'other.test' }), ['offer']);
  assert.deepEqual(await list({ subject: "' OR 1=1 --" }), []);
  assert.deepEqual(await list({ since: '2999-01-01' }), []);
  assert.equal((await list({ until: '2999-01-01', since: '2000-01-01' })).length, 2);
  assert.deepEqual(await store.listFolders({ apiKey: key, mailboxId: box.id }), [{ folder: 'inbox', total: 1, unread: 1 }, { folder: 'work', total: 1, unread: 0 }]);
  assert.equal((await store.updateInboundMessage({ apiKey: key, id, read: false })).read, false);
  for (const bad of [{}, { read: 'yes' }, { folder: '' }, { folder: 'a\nb' }, { labels: 'x' }, { labels: Array(21).fill('x') }]) {
    await assert.rejects(async () => store.updateInboundMessage({ apiKey: key, id, ...bad }), (error) => error.statusCode === 400);
  }
  await assert.rejects(async () => store.getInboundMessage({ apiKey: otherKey, id }), /not found/);
  await assert.rejects(async () => store.updateInboundMessage({ apiKey: otherKey, id, read: true }), /not found/);
  await assert.rejects(async () => store.listFolders({ apiKey: otherKey, mailboxId: box.id }), /mailbox not found/);
  await assert.rejects(async () => store.replyToMessage({ apiKey: otherKey, id, text: 'x' }), /not found/);
  await assert.rejects(async () => store.forwardMessage({ apiKey: otherKey, id, to: ['z@remote.test'] }), /not found/);
});

both(test, 'a reply keeps the thread and a forward carries the files', async (t, start, backend) => {
  const { store, key, byId } = await received(t, start, backend);
  const id = await byId('informe');
  const reply = await store.replyToMessage({ apiKey: key, id, text: 'thanks', replyAll: true, idempotencyKey: 'r1' });
  assert.equal((await store.replyToMessage({ apiKey: key, id, text: 'thanks', replyAll: true, idempotencyKey: 'r1' })).duplicate, true);
  const answered = await store.getMessage({ apiKey: key, id: reply.id });
  assert.deepEqual([answered.from, answered.to, answered.cc, answered.subject], ['in@a.test', ['bea@remote.test'], ['carl@remote.test', 'dora@remote.test'], 'Re: Informe de AÑO']);
  assert.deepEqual(answered.headers, { 'in-reply-to': '<one@remote.test>', references: '<zero@remote.test> <one@remote.test>' });
  const forward = await store.forwardMessage({ apiKey: key, id, to: ['z@remote.test'], text: 'fyi' });
  const forwarded = await store.getMessage({ apiKey: key, id: forward.id });
  assert.equal(forwarded.subject, 'Fwd: Informe de AÑO');
  assert.match(forwarded.text, /^fyi\n\n-+ Forwarded message[\s\S]*see the file/);
  assert.equal((await store.getAttachment({ apiKey: key, id: forward.id, index: 0 })).content.toString().trim(), 'FILE');
  const attached = await store.listAttachments({ apiKey: key, id: forward.id });
  assert.deepEqual([attached[1].filename, attached[1].contentType], ['.._old.eml', 'application/octet-stream']);
  await assert.rejects(async () => store.replyToMessage({ apiKey: key, id, text: 'x', from: 'in@not-mine.test' }), /not been verified/);
  const actions = (await store.listAuditEvents({ apiKey: key })).map((event) => event.action);
  for (const action of ['replyToMessage', 'forwardMessage']) assert.ok(actions.includes(action), action);
});

both(test, 'quarantined mail cannot be sent onwards', async (t, start, backend) => {
  const env = await received(t, start, backend);
  const id = await env.byId('offer');
  await env.query(`UPDATE ${backend === 'postgres' ? 'postry_' : ''}inbound_messages SET status='quarantined'${backend === 'postgres' ? '' : ' RETURNING id'}`);
  await assert.rejects(async () => env.store.replyToMessage({ apiKey: env.key, id, text: 'x' }), /quarantined/);
  await assert.rejects(async () => env.store.forwardMessage({ apiKey: env.key, id, to: ['z@remote.test'] }), /quarantined/);
});

both(test, 'the HTTP API exposes the mailbox operations', async (t, start, backend) => {
  const { store, key, box, byId } = await received(t, start, backend);
  const id = await byId('informe');
  const server = await store.listen();
  const call = async (path, method = 'GET', body) => {
    const response = await fetch(`http://127.0.0.1:${server.port}/api/v1/${path}`, { method, headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    return [response.status, await response.json()];
  };
  assert.equal((await call(`inbound/${id}`, 'PATCH', { read: true, labels: ['x'] }))[1].read, true);
  assert.equal((await call(`mailboxes/${box.id}/messages?unread=false&label=x`))[1].data.length, 1);
  assert.equal((await call(`mailboxes/${box.id}/messages?unread=maybe`))[0], 400);
  assert.equal((await call(`mailboxes/${box.id}/folders`))[1].data.length, 1);
  assert.equal((await call(`inbound/${id}`))[1].headerFrom, 'bea@remote.test');
  assert.equal((await call(`inbound/${id}/reply`, 'POST', { text: 'ok' }))[0], 202);
  assert.equal((await call(`inbound/${id}/forward`, 'POST', { to: ['z@remote.test'] }))[0], 202);
  assert.equal((await call('inbound/nope'))[0], 404);
});

test('the new columns are added to a database that already holds mail', async (t) => {
  const { Postry } = await import('../../../src/index.js');
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-up2-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  let engine = await Postry.create({ dataDir });
  const tenant = engine.createTenant({ name: 'a' });
  const project = engine.createProject({ tenantId: tenant.id, name: 'a' });
  const { secret } = engine.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'a' });
  engine.db.exec(`${['from_address', 'seen_at', 'folder', 'labels_json'].map((column) => `ALTER TABLE inbound_messages DROP COLUMN ${column};`).join('')} DELETE FROM schema_migrations WHERE version=15`);
  await engine.close();
  engine = await Postry.create({ dataDir });
  t.after(() => engine.close());
  assert.ok(engine.db.prepare('PRAGMA table_info(inbound_messages)').all().some((column) => column.name === 'folder'));
  assert.deepEqual(engine.listMailboxes({ apiKey: secret }), []);
});
