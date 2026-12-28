// V5: one contract, two backends (POSTRY-042 acceptance: parity proven by the same suite).
import test from 'node:test';
import assert from 'node:assert/strict';
import { deliver, message, sink, wait } from '../../v2/tests/helpers.mjs';
import { both } from './helpers.mjs';

const code = (status) => (error) => error.statusCode === status;
const call = async (operation) => operation();
const mime = (body, from = 's@evil.test') => [`From: ${from}`, 'To: in@a.test', 'Subject: hello', '', body].join('\r\n');

both(test, 'drafts, templates, messages and mailboxes behave the same', async (t, start) => {
  const { store, key } = await start();
  const box = await store.createMailbox({ apiKey: key, address: 'IN@a.test' });
  assert.equal(box.address, 'in@a.test');
  const draft = await store.saveDraft({ apiKey: key, from: 'x@a.test', to: ['Mixed.Case@Remote.test'], subject: 's', text: 'one' });
  assert.equal((await store.saveDraft({ apiKey: key, id: draft.id, from: 'x@a.test', to: draft.to, subject: 's', text: 'two' })).text, 'two');
  assert.deepEqual((await store.getDraft({ apiKey: key, id: draft.id })).to, ['Mixed.Case@Remote.test']);
  await assert.rejects(call(() => store.saveDraft({ apiKey: key, id: '00000000-0000-4000-8000-000000000000', from: 'x@a.test', text: 'x' })), code(404));
  const sent = await store.sendDraft({ apiKey: key, id: draft.id, idempotencyKey: 'k1' });
  assert.equal((await store.sendDraft({ apiKey: key, id: draft.id, idempotencyKey: 'k1' })).duplicate, true);
  assert.deepEqual((await store.getMessage({ apiKey: key, id: sent.id })).to, ['Mixed.Case@Remote.test']);
  await store.saveTemplate({ apiKey: key, name: ' greet ', subject: 'Hi {{n}}', html: '<p>{{n}}</p>' });
  assert.deepEqual(await store.renderTemplate({ apiKey: key, name: 'greet', variables: { n: '<b>' } }), { subject: 'Hi <b>', text: '', html: '<p>&lt;b&gt;</p>' });
});

both(test, 'malformed and foreign identifiers are 404 and never cross tenants', async (t, start) => {
  const { store, key, otherKey } = await start();
  const box = await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const draft = await store.saveDraft({ apiKey: key, from: 'x@a.test', to: ['r@remote.test'], subject: 's', text: 'secret' });
  const sent = await store.send(message(key, { idempotencyKey: 'own' }));
  for (const [apiKey, ids] of [[key, ['not-a-uuid', "'; --"]], [otherKey, [sent.id, draft.id, box.id]]]) {
    for (const id of ids) {
      await assert.rejects(call(() => store.getMessage({ apiKey, id })), code(404));
      await assert.rejects(call(() => store.getDraft({ apiKey, id })), code(404));
      await assert.rejects(call(() => store.sendDraft({ apiKey, id })), code(404));
      await assert.rejects(call(() => store.deleteDraft({ apiKey, id })), code(404));
      await assert.rejects(call(() => store.deleteMailbox({ apiKey, id })), code(404));
      await assert.rejects(call(() => store.listMailboxMessages({ apiKey, mailboxId: id })), code(404));
      await assert.rejects(call(() => store.resolveDelivery({ apiKey, id, action: 'retry' })), code(404));
      await assert.rejects(call(() => store.saveDraft({ apiKey, id, from: 'x@a.test', text: 'overwrite' })), code(404));
    }
  }
  for (const list of ['listMessages', 'listDrafts', 'listMailboxes', 'listEvents']) assert.deepEqual(await store[list]({ apiKey: otherKey }), []);
  assert.equal((await store.getDraft({ apiKey: key, id: draft.id })).text, 'secret');
});

both(test, 'pagination neither skips nor repeats rows that share a timestamp', async (t, start, backend) => {
  const { store, key, query } = await start();
  for (let index = 0; index < 7; index += 1) await store.send(message(key, { subject: `m${index}` }));
  const table = backend === 'sqlite' ? 'messages' : 'postry_messages';
  await query(`UPDATE ${table} SET created_at='2026-01-01T00:00:00.000Z'`);
  const seen = [];
  let cursor = {};
  for (;;) {
    const rows = await store.listMessages({ apiKey: key, limit: 3, ...cursor });
    if (!rows.length) break;
    seen.push(...rows.map((row) => row.id));
    cursor = { before: new Date(rows.at(-1).createdAt).toISOString(), beforeId: rows.at(-1).id };
    assert.ok(seen.length <= 7, 'repeated rows');
  }
  assert.equal(new Set(seen).size, 7);
  await assert.rejects(call(() => store.listMessages({ apiKey: key, beforeId: 'x' })), code(400));
});

both(test, 'a mailbox stays readable after mail that imitates a sealed value', async (t, start) => {
  const { store, key } = await start();
  const box = await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const smtp = await store.listenSmtp();
  const bodies = ['\u0001pe1:k:AAAA', '\u0001pe2:k:AAAA', '\u0001p00:literal'];
  for (const body of bodies) assert.match(await deliver(smtp.port, { data: mime(body) }), /^250/);
  const stored = await store.listMailboxMessages({ apiKey: key, mailboxId: box.id });
  assert.deepEqual(stored.map((item) => item.text.trim()).sort(), [...bodies].sort());
});

both(test, 'concurrent SMTP deliveries never exceed the storage quota', async (t, start) => {
  const { store, key } = await start({ limits: { storedBytes: 3000 } });
  const box = await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const smtp = await store.listenSmtp();
  const replies = await Promise.all(Array.from({ length: 12 }, () => deliver(smtp.port, { data: mime('q'.repeat(900)) })));
  const accepted = replies.filter((reply) => reply.startsWith('250')).length;
  assert.equal(accepted, 3, replies.join('\n'));
  assert.ok(replies.every((reply) => /^(250|452)/.test(reply)));
  assert.equal((await store.listMailboxMessages({ apiKey: key, mailboxId: box.id })).length, 3);
});

both(test, 'the receiver enforces rate limits and DMARC reject', async (t, start) => {
  const { store, key } = await start();
  await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const resolver = { resolveTxt: async (name) => {
    if (name === '_dmarc.bank.test') return [['v=DMARC1; p=reject']];
    throw Object.assign(new Error('nx'), { code: 'ENODATA' });
  }, resolveMx: async () => [], resolve4: async () => [], resolve6: async () => [] };
  const smtp = await store.listenSmtp({ maxMessagesPerMinutePerIp: 2, domainAuth: { verifyDmarc: true, resolver } });
  assert.match(await deliver(smtp.port, { data: mime('forged', 'ceo@bank.test') }), /^550/);
  assert.match(await deliver(smtp.port, { data: mime('ok') }), /^250/);
  assert.match(await deliver(smtp.port, { data: mime('third') }), /^421/);
});

const dsn = (reference, recipient, action) => ['Content-Type: multipart/report; report-type=delivery-status; boundary=b', '', '--b',
  'Content-Type: message/delivery-status', '', `Final-Recipient: rfc822; ${recipient}`, `Action: ${action}`, 'Status: 5.1.1', '--b',
  'Content-Type: text/rfc822-headers', '', `Message-ID: <${reference}@postry.local>`, '--b--'].join('\r\n');

for (const [first, second, expected] of [['delivered', 'failed', 'partial_bounce'], ['delivered', 'delivered', 'delivered_to_remote'], ['failed', 'failed', 'bounced']]) {
  both(test, `delivery reports: ${first} then ${second} gives ${expected}`, async (t, start) => {
    const smtpSink = await sink(t);
    const { store, key, worker } = await start({ smtpTransport: { host: '127.0.0.1', port: smtpSink.port } });
    await store.createMailbox({ apiKey: key, address: 'in@a.test' });
    const { id } = await store.send(message(key, { to: ['one@remote.test', 'two@remote.test'] }));
    await worker();
    const reference = smtpSink.received[0].match(/^Message-ID: <([^@>]+)@postry\.local>/im)[1];
    const receiver = await store.listenSmtp();
    await deliver(receiver.port, { from: '', data: dsn(reference, 'one@remote.test', first) });
    await deliver(receiver.port, { from: '', data: dsn(reference, 'two@remote.test', second) });
    assert.equal((await store.getMessage({ apiKey: key, id })).status, expected);
  });
}

both(test, 'a job whose lease keeps expiring fails once and says so', async (t, start, backend) => {
  const { store, key, query } = await start(backend === 'sqlite' ? { smtpTransport: { host: '127.0.0.1', port: 1, maxAttempts: 2 } } : { maxAttempts: 2 });
  const { id } = await store.send(message(key));
  const claim = () => (backend === 'sqlite' ? store.claimJob({ leaseMs: 100 }) : store.claimMessage({ leaseMs: 100 }));
  for (let attempt = 0; attempt < 2; attempt += 1) { assert.ok(await claim()); await wait(200); }
  assert.equal(await claim(), null);
  assert.equal((await store.getMessage({ apiKey: key, id })).status, 'failed');
  const events = await store.listEvents({ apiKey: key });
  assert.equal(events.filter((event) => event.type === 'message.failed').length, 1, JSON.stringify(await query('SELECT 1')));
});

both(test, 'the HTTP API answers identically', async (t, start, backend) => {
  const { store, key } = await start();
  const api = await store.listen();
  const request = async (method, path, { body, auth = key, headers = {} } = {}) => {
    const response = await fetch(`http://127.0.0.1:${api.port}${path}`, { method, headers: { ...(auth ? { authorization: `Bearer ${auth}` } : {}), ...headers }, body });
    return [response.status, await response.json()];
  };
  const send = JSON.stringify({ from: 'x@a.test', to: ['r@remote.test'], subject: 's', text: 't' });
  assert.deepEqual((await request('GET', '/api/v1/health', { auth: null }))[1], { status: 'ok', mode: backend === 'sqlite' ? 'local' : 'postgres' });
  assert.equal((await request('POST', '/api/v1/messages', { body: send, headers: { 'idempotency-key': 'h' } }))[0], 202);
  assert.equal((await request('POST', '/api/v1/messages', { body: send, headers: { 'idempotency-key': 'h' } }))[0], 200);
  assert.equal((await request('POST', '/api/v1/messages', { body: '{', }))[0], 400);
  assert.equal((await request('POST', '/api/v1/messages', { body: 'null' }))[0], 400);
  assert.equal((await request('POST', '/api/v1/messages', { body: send, auth: 'ptry_wrong_key_wrong_key' }))[0], 401);
  const [tooBig, error] = await request('POST', '/api/v1/mailboxes', { body: JSON.stringify({ address: 'a'.repeat(9000) }) });
  assert.deepEqual([tooBig, error.error.code], [413, 'payload_too_large']);
  assert.equal((await request('GET', '/api/v1/messages?limit=0'))[0], 400);
  assert.equal((await request('GET', '/api/v1/messages?before=nonsense'))[0], 400);
  assert.equal((await request('DELETE', '/api/v1/drafts/%E0%A4%A'))[0], 400);
  assert.equal((await request('GET', '/api/v1/unknown'))[0], 404);
  assert.equal((await request('PUT', '/api/v1/messages'))[0], 404);
});

both(test, 'bodies are never stored in clear when encryption is configured', async (t, start, backend) => {
  const { store, key, query, worker } = await start({ encryption: { activeKey: 'k1', keys: { k1: Buffer.alloc(32, 7) } } });
  const secret = 'PLAINTEXT-CANARY';
  await store.createMailbox({ apiKey: key, address: 'in@a.test' });
  const draft = await store.saveDraft({ apiKey: key, from: 'x@a.test', to: ['in@a.test'], subject: 's', text: secret, html: secret });
  await store.saveTemplate({ apiKey: key, name: 'n', subject: 's', text: secret });
  await store.sendDraft({ apiKey: key, id: draft.id });
  await store.saveDraft({ apiKey: key, from: 'x@a.test', subject: 's', text: secret, html: secret });
  await store.send({ apiKey: key, from: 'x@a.test', to: ['in@a.test'], subject: 's', text: secret });
  await worker();
  await worker();
  const prefix = backend === 'postgres' ? 'postry_' : '';
  for (const table of ['messages', 'drafts', 'templates', 'inbound_messages']) {
    const rows = await query(`SELECT * FROM ${prefix}${table}`);
    assert.ok(rows.length, `${table} has rows`);
    for (const row of rows) {
      for (const value of Object.values(row)) {
        assert.ok(!(Buffer.isBuffer(value) || value instanceof Uint8Array ? Buffer.from(value).toString('latin1') : String(value)).includes(secret), `${table} stores clear text`);
      }
    }
  }
});

both(test, 'key rotation survives a restart and ciphertext is bound to tenant, row and field', async (t, start, backend) => {
  const k1 = Buffer.alloc(32, 1);
  const k2 = Buffer.alloc(32, 2);
  const { store, key, otherKey, query, reopen } = await start({ encryption: { activeKey: 'k1', keys: { k1 } } });
  const save = (apiKey, text) => store.saveDraft({ apiKey, from: 'x@a.test', subject: 's', text, html: `${text}-html` });
  const first = await save(key, 'first');
  const second = await save(key, 'second');
  const foreign = await save(otherKey, 'foreign');

  const rotated = await reopen({ encryption: { activeKey: 'k2', keys: { k1, k2 } } });
  assert.equal((await rotated.getDraft({ apiKey: key, id: first.id })).text, 'first');
  assert.ok((await rotated.reencrypt()).rows >= 3);
  const only = await reopen({ encryption: { activeKey: 'k2', keys: { k2 } } });
  assert.equal((await only.getDraft({ apiKey: key, id: first.id })).text, 'first');
  assert.equal((await only.getDraft({ apiKey: otherKey, id: foreign.id })).html, 'foreign-html');

  const table = backend === 'postgres' ? 'postry_drafts' : 'drafts';
  const column = async (name, id) => (await query(`SELECT ${name} AS value FROM ${table} WHERE id='${id}'`))[0].value;
  const original = await column('text_body', first.id);
  for (const [source, sourceId] of [['html_body', first.id], ['text_body', second.id], ['text_body', foreign.id]]) {
    await query(`UPDATE ${table} SET text_body='${await column(source, sourceId)}' WHERE id='${first.id}'`);
    await assert.rejects(async () => only.getDraft({ apiKey: key, id: first.id }), `${source} of ${sourceId}`);
  }
  await query(`UPDATE ${table} SET text_body='${original}' WHERE id='${first.id}'`);
  assert.equal((await only.getDraft({ apiKey: key, id: first.id })).text, 'first');
});
