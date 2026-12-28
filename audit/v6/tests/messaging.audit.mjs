// Phase C: cc, bcc, replyTo and custom headers, on both backends. Loopback only.
import assert from 'node:assert/strict';
import test from 'node:test';
import { simpleParser } from 'mailparser';
import { both } from '../../v5/tests/helpers.mjs';
import { sink } from '../../v2/tests/helpers.mjs';

const base = { from: 'a@a.test', to: ['to@a.test'], subject: 's', text: 't' };
const extra = { cc: ['cc@a.test'], bcc: ['hidden@a.test'], replyTo: 'replies@a.test', headers: { 'List-Unsubscribe': '<mailto:off@a.test>', 'X-Campaign': 'spring' } };

both(test, 'cc, bcc, replyTo and headers are stored, delivered and never leak bcc', async (t, start, backend) => {
  const smtp = await sink(t);
  const env = await start({ smtpTransport: { host: '127.0.0.1', port: smtp.port, retryDelayMs: 0 } });
  const { store, key: apiKey } = env;
  const sent = await store.send({ apiKey, ...base, ...extra });
  const stored = await store.getMessage({ apiKey, id: sent.id });
  assert.deepEqual([stored.cc, stored.bcc, stored.replyTo, stored.headers], [extra.cc, extra.bcc, extra.replyTo, extra.headers]);
  const outcome = await env.worker();
  assert.equal(smtp.received.length, 1, JSON.stringify(outcome));
  // The envelope: who the relay was asked to deliver to.
  const rows = await env.query(`SELECT recipient FROM ${backend === 'postgres' ? 'postry_' : ''}delivery_recipients ORDER BY recipient`);
  assert.deepEqual(rows.map((row) => row.recipient), ['cc@a.test', 'hidden@a.test', 'to@a.test']);
  const raw = smtp.received[0];
  assert.doesNotMatch(raw, /hidden@a\.test|^bcc:/im);
  const parsed = await simpleParser(raw.slice(0, raw.indexOf('\r\n.\r\n')));
  assert.equal(parsed.cc.text, 'cc@a.test');
  assert.equal(parsed.replyTo.text, 'replies@a.test');
  assert.equal(parsed.headers.get('x-campaign'), 'spring');
});

both(test, 'a local capture reaches cc and bcc mailboxes, and drafts keep the envelope', async (t, start) => {
  const env = await start();
  const { store, key: apiKey } = env;
  const box = await store.createMailbox({ apiKey, address: 'hidden@a.test' });
  const draft = await store.saveDraft({ apiKey, ...base, ...extra });
  assert.deepEqual((await store.getDraft({ apiKey, id: draft.id })).bcc, extra.bcc);
  await store.sendDraft({ apiKey, id: draft.id });
  await env.worker();
  const [received] = await store.listMailboxMessages({ apiKey, mailboxId: box.id });
  assert.equal(received.subject, 's');
  assert.equal(Object.hasOwn(await store.saveDraft({ apiKey, ...base }), 'cc'), false);
});

both(test, 'the envelope is validated and part of the idempotency check', async (t, start) => {
  const { store, key: apiKey } = await start();
  const rejects = (input, pattern) => assert.rejects(async () => store.send({ apiKey, ...base, ...input }), pattern);
  await rejects({ headers: { From: 'x@evil.example' } }, /not allowed/);
  await rejects({ headers: { 'X-Postry-Message-ID': '1' } }, /not allowed/);
  await rejects({ headers: { 'X-A': 'one\r\nBcc: x@evil.example' } }, /printable ASCII/);
  await rejects({ cc: ['bad'] }, /valid email/);
  await rejects({ replyTo: 'a@a.test\r\nX: y' }, /valid email/);
  await rejects({ bcc: Array.from({ length: 100 }, (_, i) => `u${i}@a.test`) }, /100 addresses/);
  await store.send({ apiKey, ...base, idempotencyKey: 'k' });
  await rejects({ idempotencyKey: 'k', bcc: ['other@a.test'] }, /different payload/);
});

const later = () => new Date(Date.now() + 3_600_000).toISOString();

both(test, 'a scheduled message waits, can be cancelled and is never sent afterwards', async (t, start) => {
  const env = await start();
  const { store, key: apiKey } = env;
  const sent = await store.send({ apiKey, ...base, sendAt: later(), tags: ['news'], metadata: { order: '7' } });
  assert.equal(sent.status, 'scheduled');
  await env.worker();
  const waiting = await store.getMessage({ apiKey, id: sent.id });
  assert.deepEqual([waiting.status, waiting.tags, waiting.metadata], ['scheduled', ['news'], { order: '7' }]);
  await assert.rejects(async () => store.cancel({ apiKey: env.otherKey, id: sent.id }), /not found/);
  assert.equal((await store.cancel({ apiKey, id: sent.id })).status, 'cancelled');
  assert.equal((await store.cancel({ apiKey, id: sent.id })).status, 'cancelled');
  assert.equal((await store.getMessage({ apiKey, id: sent.id })).status, 'cancelled');
  assert.equal((await store.purge({ apiKey, before: later() })).messages, 1);
});

both(test, 'a due message is sent, a sent one cannot be cancelled and drafts schedule too', async (t, start) => {
  const env = await start();
  const { store, key: apiKey } = env;
  const sent = await store.send({ apiKey, ...base, sendAt: new Date(Date.now() - 1000).toISOString() });
  assert.equal(sent.status, 'queued');
  await env.worker();
  await assert.rejects(async () => store.cancel({ apiKey, id: sent.id }), /no longer be cancelled/);
  const draft = await store.saveDraft({ apiKey, ...base, sendAt: later() });
  assert.equal((await store.sendDraft({ apiKey, id: draft.id })).status, 'scheduled');
  await assert.rejects(async () => store.send({ apiKey, ...base, sendAt: '2099-01-01T00:00:00Z' }), /a year/);
  await assert.rejects(async () => store.send({ apiKey, ...base, tags: ['bad tag'] }), /tags/);
  await assert.rejects(async () => store.send({ apiKey, ...base, metadata: { a: 1 } }), /metadata/);
});

both(test, 'a database from the previous schema is upgraded on restart and keeps its schedule', async (t, start, backend) => {
  const env = await start();
  const { key: apiKey } = env;
  const old = await env.store.send({ apiKey, ...base });
  const postgres = backend === 'postgres';
  for (const table of ['messages', 'drafts']) await (postgres ? env.query(`ALTER TABLE postry_${table} DROP COLUMN extra_json`) : env.query(`ALTER TABLE ${table} DROP COLUMN extra_json`));
  if (postgres) {
    await env.query('ALTER TABLE postry_jobs DROP CONSTRAINT postry_jobs_status_check');
    await env.query("ALTER TABLE postry_jobs ADD CONSTRAINT postry_jobs_status_check CHECK (status IN ('queued','processing','completed','failed','delivery_uncertain'))");
    await env.query('DELETE FROM postry_schema_migrations WHERE version=9');
  } else await env.query('DELETE FROM schema_migrations WHERE version=13');
  let store = await env.reopen({});
  assert.equal((await store.getMessage({ apiKey, id: old.id })).subject, 's');
  const sent = await store.send({ apiKey, ...base, cc: ['cc@a.test'], sendAt: later() });
  store = await env.reopen({});
  assert.deepEqual((await store.getMessage({ apiKey, id: sent.id })).cc, ['cc@a.test']);
  assert.equal((await store.cancel({ apiKey, id: sent.id })).status, 'cancelled');
});
