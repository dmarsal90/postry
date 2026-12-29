// Phase E, delivery 6: automatic forwarding as a new message from the mailbox, only to confirmed addresses.
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LocalBlobStore } from '../../../src/attachments.js';
import { simpleParser } from 'mailparser';
import { deliver, sink } from '../../v2/tests/helpers.mjs';
import { both } from '../../v5/tests/helpers.mjs';

const call = (work) => new Promise((resolve) => resolve(work()));

async function setup(t, start, backend) {
  const files = mkdtempSync(join(tmpdir(), 'postry-files-'));
  t.after(() => rmSync(files, { recursive: true, force: true }));
  // A loopback sink stands in for the next server: nothing leaves the machine.
  const next = await sink(t);
  const env = await start({ smtpTransport: { host: '127.0.0.1', port: next.port, retryDelayMs: 0 }, ...(backend === 'postgres' ? { attachmentStore: new LocalBlobStore(files) } : {}) });
  const smtp = await env.store.listenSmtp({ maxMessagesPerMinutePerIp: 1000 });
  const mailbox = await env.store.createMailbox({ apiKey: env.key, address: 'me@a.test' });
  const receive = (subject, { extra = [], from = 'friend@remote.test' } = {}) =>
    deliver(smtp.port, { from, to: ['me@a.test'], data: [`From: Friend <friend@remote.test>`, 'To: me@a.test', `Subject: ${subject}`, ...extra, '', 'the body'].join('\r\n') });
  const drain = async () => { while (await env.worker()); return Promise.all(next.received.splice(0).map((raw) => simpleParser(raw.split('\r\n.\r\n')[0]))); };
  const forwarded = async () => { await env.store.forwardPending(); return drain(); };
  const confirmed = async (address) => {
    const item = await env.store.createForwarding({ apiKey: env.key, mailboxId: mailbox.id, address });
    const mail = (await drain()).at(-1);
    await env.store.confirmForwarding({ apiKey: env.key, id: item.id, code: /person who asked: (\S+)/.exec(mail.text)[1] });
    return item;
  };
  return { ...env, mailbox, receive, drain, forwarded, confirmed };
}

both(test, 'nothing is forwarded until the destination hands back a code that the sender cannot read', async (t, start, backend) => {
  const { store, key, mailbox, receive, drain, forwarded } = await setup(t, start, backend);
  const item = await store.createForwarding({ apiKey: key, mailboxId: mailbox.id, address: 'Away@Remote.test' });
  assert.deepEqual([item.address, item.confirmed], ['away@remote.test', false]);
  await receive('before');
  assert.deepEqual(await forwarded().then((list) => list.map((mail) => mail.subject)), ['Confirm mail forwarding']);
  const [stored] = await store.listMessages({ apiKey: key });
  assert.equal((await store.getMessage({ apiKey: key, id: stored.id })).text, '');
  for (let attempt = 0; attempt < 5; attempt += 1) await assert.rejects(call(() => store.confirmForwarding({ apiKey: key, id: item.id, code: 'nope' })), /code is wrong/);
  await assert.rejects(call(() => store.confirmForwarding({ apiKey: key, id: item.id, code: 'nope' })), /tried too often/);

  const again = await store.createForwarding({ apiKey: key, mailboxId: mailbox.id, address: 'away@remote.test' });
  const [mail] = await drain();
  const code = /person who asked: (\S+)/.exec(mail.text)[1];
  await store.confirmForwarding({ apiKey: key, id: again.id, code });
  await assert.rejects(call(() => store.confirmForwarding({ apiKey: key, id: again.id, code })), /not found/);
  assert.deepEqual((await store.listForwardings({ apiKey: key })).map((row) => row.confirmed), [true]);
  await store.deleteForwarding({ apiKey: key, id: again.id });
  await receive('after deletion');
  assert.deepEqual(await forwarded(), []);
});

both(test, 'a forward is a new message from the mailbox, once, and never loops', async (t, start, backend) => {
  const { store, key, mailbox, receive, forwarded, confirmed } = await setup(t, start, backend);
  await confirmed('away@remote.test');
  await receive('news');
  const [mail, ...rest] = await forwarded();
  assert.equal(rest.length, 0);
  assert.deepEqual([mail.from.value[0].address, mail.to.value[0].address, mail.subject, mail.headers.get('x-loop')], ['me@a.test', 'away@remote.test', 'Fwd: news', 'me@a.test']);
  assert.match(mail.text, /friend@remote\.test[\s\S]*the body/);
  assert.deepEqual(await forwarded(), []);
  await receive('looped', { extra: ['X-Loop: other@b.test'] });
  await receive('auto', { extra: ['Auto-Submitted: auto-replied'] });
  await receive('bounce', { from: '' });
  await store.createRule({ apiKey: key, mailboxId: mailbox.id, subject: 'held', quarantine: true });
  await receive('held');
  assert.deepEqual(await forwarded(), []);
});

both(test, 'only a manager of the project forwards, and never back into this system', async (t, start, backend) => {
  const { store, key, otherKey, mailbox, confirmed } = await setup(t, start, backend);
  const create = (apiKey, address) => call(() => store.createForwarding({ apiKey, mailboxId: mailbox.id, address }));
  await assert.rejects(create(key, 'me@a.test'), /this system receives/);
  await assert.rejects(create(otherKey, 'away@remote.test'), /mailbox not found/);
  const item = await confirmed('away@remote.test');
  await assert.rejects(create(key, 'away@remote.test'), /already forwards/);
  assert.deepEqual(await store.listForwardings({ apiKey: otherKey }), []);
  await assert.rejects(call(() => store.deleteForwarding({ apiKey: otherKey, id: item.id })), /not found/);
});

both(test, 'forwarding over HTTP is audited and survives a restart and an upgrade', async (t, start, backend) => {
  const { store, key, mailbox, reopen, query, confirmed, receive } = await setup(t, start, backend);
  const server = await store.listen({ port: 0 });
  const http = async (path, method = 'GET', body) => {
    const response = await fetch(`http://127.0.0.1:${server.port}/api/v1/${path}`, { method, headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    return [response.status, await response.json()];
  };
  const [status, item] = await http('forwardings', 'POST', { mailboxId: mailbox.id, address: 'away@remote.test' });
  assert.equal(status, 201);
  assert.equal((await http(`forwardings/${item.id}/confirm`, 'POST', { code: 'nope' }))[0], 400);
  assert.deepEqual((await http('forwardings'))[1].data.map((row) => [row.address, row.confirmed]), [['away@remote.test', false]]);
  assert.equal((await http(`forwardings/${item.id}`, 'DELETE'))[0], 200);
  const actions = (await store.listAuditEvents({ apiKey: key })).map((event) => event.action);
  for (const action of ['createForwarding', 'confirmForwarding', 'deleteForwarding']) assert.ok(actions.includes(action), action);

  await confirmed('kept@remote.test');
  let restarted = await reopen({});
  assert.deepEqual((await restarted.listForwardings({ apiKey: key })).map((row) => row.confirmed), [true]);
  const prefix = backend === 'postgres' ? 'postry_' : '';
  for (const table of ['forward_jobs', 'forwardings']) await query(`DROP TABLE ${prefix}${table}`);
  await query(backend === 'postgres' ? 'DELETE FROM postry_schema_migrations WHERE version=16' : 'DELETE FROM schema_migrations WHERE version=18');
  restarted = await reopen({});
  assert.deepEqual(await restarted.listForwardings({ apiKey: key }), []);
});

both(test, 'deleting the mailbox takes its forwards and the mail waiting for them', async (t, start) => {
  const { store, key, mailbox, confirmed, receive, forwarded } = await setup(t, start);
  await confirmed('away@remote.test');
  await receive('pending');
  await store.deleteMailbox({ apiKey: key, id: mailbox.id });
  assert.deepEqual(await store.listForwardings({ apiKey: key }), []);
  assert.deepEqual(await forwarded(), []);
});
