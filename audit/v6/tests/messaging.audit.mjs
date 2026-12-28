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
