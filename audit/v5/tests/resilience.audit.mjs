// V5: concurrency, restart, migration and bounded fuzzing. Loopback only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomInt, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { parseDeliveryStatusReport } from '../../../src/dsn.js';
import { verifyDkim } from '../../../src/dkim.js';
import { evaluateSpf } from '../../../src/domain-auth.js';
import { deliver, dns, fixture, message, sink, wait } from '../../v2/tests/helpers.mjs';
import { both, connectionString } from './helpers.mjs';

both(test, 'parallel workers deliver every queued message exactly once', async (t, start) => {
  const peer = await sink(t, { delayMs: () => randomInt(5) });
  const { store, key, worker, query } = await start({ smtpTransport: { host: '127.0.0.1', port: peer.port } });
  for (let n = 0; n < 30; n += 1) await store.send(message(key, { subject: `n-${n}-end`, idempotencyKey: `p${n}` }));
  await Promise.all(Array.from({ length: 6 }, async () => { while (await worker()) { /* drain */ } }));
  const subjects = peer.received.map((raw) => raw.match(/^Subject: (n-\d+-end)/m)?.[1]);
  assert.equal(peer.received.length, 30);
  assert.equal(new Set(subjects).size, 30);
  assert.equal((await store.listMessages({ apiKey: key, limit: 100 })).filter((row) => row.status === 'accepted_by_smtp').length, 30);
});

both(test, 'concurrent sends with one idempotency key create one message', async (t, start) => {
  const { store, key } = await start();
  const results = await Promise.all(Array.from({ length: 20 }, async () => store.send(message(key, { idempotencyKey: 'same' }))));
  assert.equal(new Set(results.map((item) => item.id)).size, 1);
  assert.equal(results.filter((item) => !item.duplicate).length, 1);
});

test('sqlite: queued mail and drafts survive a restart', async (t) => {
  const { mail, dataDir, key } = await fixture(t);
  const draft = mail.saveDraft({ apiKey: key.secret, from: 'x@a.test', subject: 's', text: 'kept' });
  const sent = mail.send(message(key.secret));
  await mail.close();
  const again = await Postry.create({ dataDir });
  try {
    assert.equal(again.getDraft({ apiKey: key.secret, id: draft.id }).text, 'kept');
    assert.equal(again.processNext().id, sent.id);
  } finally { await again.close(); }
});

test('postgres: schema 6 with microsecond timestamps upgrades in place, concurrently and repeatably', { skip: connectionString ? false : 'no PostgreSQL' }, async (t) => {
  const store = new PostgresStore({ connectionString });
  t.after(() => store.close());
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  const tenant = await store.createTenant({ name: 't' });
  const project = await store.createProject({ tenantId: tenant.id, name: 'p' });
  const { secret } = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' });
  await store.pool.query(`ALTER TABLE postry_drafts ALTER COLUMN created_at TYPE timestamptz, ALTER COLUMN updated_at TYPE timestamptz;
    DROP TABLE postry_smtp_rate_limits; DELETE FROM postry_schema_migrations; INSERT INTO postry_schema_migrations(version) VALUES(6)`);
  for (let n = 0; n < 6; n += 1) {
    await store.pool.query(`INSERT INTO postry_drafts(id,tenant_id,project_id,from_address,to_json,subject,text_body,html_body,created_at,updated_at)
      VALUES(gen_random_uuid(),$1,$2,'x@a.test','[]',$3,'','','2026-01-01 00:00:00.123456+00','2026-01-01 00:00:00.123456+00')`, [tenant.id, project.id, `d${n}`]);
  }
  await Promise.all([store.migrate(), store.migrate(), store.migrate()]);
  await store.migrate();
  const { rows } = await store.pool.query(`SELECT datetime_precision AS p FROM information_schema.columns WHERE table_name='postry_drafts' AND column_name='updated_at'`);
  assert.equal(rows[0].p, 3);
  const seen = new Set();
  let cursor = {};
  for (let guard = 0; guard < 10; guard += 1) {
    const page = await store.listDrafts({ apiKey: secret, limit: 2, ...cursor });
    if (!page.length) break;
    for (const draft of page) seen.add(draft.subject);
    cursor = { before: page.at(-1).updatedAt.toISOString(), beforeId: page.at(-1).id };
  }
  assert.equal(seen.size, 6);
});

const junk = (size) => {
  const alphabet = ['a', ':', ';', '=', ' ', '\r\n', '\t', '@', '<', '>', '.', '/', '-', '"', '\0', 'é', 'v=spf1 ', 'include:', 'DKIM-Signature: ', 'From: ', 'Content-Type: multipart/report; report-type=delivery-status\r\n'];
  let out = '';
  while (out.length < size) out += alphabet[randomInt(alphabet.length)];
  return out;
};

test('fuzz: parsers return a verdict instead of throwing on 1500 random inputs each', async () => {
  for (let n = 0; n < 1500; n += 1) {
    const input = junk(randomInt(1, 400));
    parseDeliveryStatusReport(input);
    const dkim = await verifyDkim(Buffer.from(`DKIM-Signature: ${input}\r\nFrom: a@b.test\r\n\r\n${input}`), { resolveTxt: async () => [[input]] });
    assert.ok(['none', 'fail', 'temperror'].includes(dkim.status), `dkim ${JSON.stringify(input)}`);
    const spf = await evaluateSpf({ ip: '192.0.2.1', mailFrom: 'a@b.test', resolver: { ...dns({}), resolveTxt: async () => [[`v=spf1 ${input}`]] } });
    assert.ok(typeof spf.result === 'string', `spf ${JSON.stringify(input)}`);
  }
});

test('fuzz: the HTTP API answers 4xx, never 5xx, to 400 hostile requests', async (t) => {
  const { mail, key } = await fixture(t);
  const api = await mail.listen({ port: 0 });
  const base = `http://127.0.0.1:${api.port}`;
  const paths = ['/api/v1/messages', '/api/v1/drafts', '/api/v1/mailboxes', '/api/v1/domains', '/api/v1/purge', '/api/v1/templates/%E0%A4%A/render', '/api/v1/messages/x/resolve', '/api/v1/events'];
  const bodies = () => [junk(randomInt(1, 200)), '{}', '[]', 'null', '{"from":1,"to":{}}', '{"to":[null]}', `{"text":"${'a'.repeat(100)}`, '{"__proto__":{"x":1},"variables":{"constructor":1}}', randomBytes(64)];
  for (let n = 0; n < 400; n += 1) {
    const method = ['GET', 'POST', 'DELETE', 'PUT'][randomInt(4)];
    const all = bodies();
    const query = randomInt(2) ? `?limit=${encodeURIComponent(junk(6))}&before=${encodeURIComponent(junk(8))}&beforeId=${encodeURIComponent(junk(8))}` : '';
    const response = await fetch(`${base}${paths[randomInt(paths.length)]}${query}`, { method,
      headers: { authorization: `Bearer ${key.secret}` }, ...(method === 'GET' ? {} : { body: all[randomInt(all.length)] }) });
    assert.ok(response.status < 500, `${method} ${response.url} -> ${response.status}`);
    await response.arrayBuffer();
  }
});

test('fuzz: the SMTP receiver survives raw garbage and still accepts mail', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const errors = [];
  const smtp = await mail.listenSmtp({ port: 0, maxMessagesPerMinutePerIp: 1000, onError: (error) => errors.push(error) });
  for (let n = 0; n < 60; n += 1) {
    await new Promise((resolve) => {
      const socket = connect(smtp.port, '127.0.0.1', () => {
        socket.write(n % 2 ? randomBytes(randomInt(1, 2000)) : `EHLO x\r\nMAIL FROM:<${junk(30)}>\r\nRCPT TO:<${junk(30)}>\r\nDATA\r\n${junk(200)}\r\n`);
        setTimeout(() => { socket.destroy(); resolve(); }, 5);
      });
      socket.on('error', () => resolve());
    });
  }
  await wait(200);
  assert.match(await deliver(smtp.port, { data: 'From: s@evil.test\r\nSubject: after\r\n\r\nok' }), /^250/);
});

test('postgres: an event stamped within the current millisecond is already due for its webhook', { skip: connectionString ? false : 'no PostgreSQL' }, async (t) => {
  const peer = createServer((request, response) => { request.resume(); response.writeHead(204).end(); });
  await new Promise((resolve) => peer.listen(0, '127.0.0.1', resolve));
  const owner = { tenantId: `w-${randomUUID()}`, projectId: `p-${randomUUID()}` };
  const store = new PostgresStore({ connectionString, webhook: { url: `http://127.0.0.1:${peer.address().port}/e`, secret: 'test-webhook-secret-long-enough', ...owner } });
  t.after(async () => { await store.close(); peer.closeAllConnections(); peer.close(); });
  await store.migrate();
  await store.createTenant({ id: owner.tenantId, name: 'w' });
  await store.createProject({ tenantId: owner.tenantId, id: owner.projectId, name: 'w' });
  const nowMs = Date.now();
  await store.pool.query(`INSERT INTO postry_events(id,tenant_id,project_id,event_type,payload,webhook_available_at)
    VALUES($1,$2,$3,'t','{}',$4::timestamptz + interval '999 microseconds')`, [randomUUID(), owner.tenantId, owner.projectId, new Date(nowMs).toISOString()]);
  assert.equal(await store.dispatchEvents({ nowMs }), 1);
});

test('sqlite: per-project counts and listings are answered through an index', async (t) => {
  const { mail } = await fixture(t);
  for (const sql of ['SELECT count(*) FROM drafts WHERE tenant_id=? AND project_id=?',
    'SELECT coalesce(sum(length(raw_mime)),0) FROM inbound_messages WHERE tenant_id=? AND project_id=?',
    'SELECT id FROM drafts WHERE tenant_id=? AND project_id=? ORDER BY updated_at DESC LIMIT 5']) {
    const plan = mail.db.prepare(`EXPLAIN QUERY PLAN ${sql}`).all().map((row) => row.detail);
    assert.ok(plan.every((line) => !line.startsWith('SCAN')), `${sql}: ${plan}`);
  }
});
