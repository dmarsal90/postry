// Phase E, delivery 3: rules, catch-all, postmaster/abuse, quarantine release and the scanner port. Loopback only.
import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deliver } from '../../v2/tests/helpers.mjs';
import { both } from '../../v5/tests/helpers.mjs';
import { discard } from '../../../test/scratch.js';

const mime = (subject, from = 'eve@other.test', body = 'x') => [`From: ${from}`, 'To: in@a.test', `Subject: ${subject}`, '', body].join('\r\n');

async function setup(t, start, options = {}) {
  const env = await start(options);
  const smtp = await env.store.listenSmtp({ maxMessagesPerMinutePerIp: 1000 });
  const send = (to, data) => deliver(smtp.port, { from: 'bounce@remote.test', to: [to], data });
  const box = (address) => env.store.createMailbox({ apiKey: env.key, address });
  const list = async (mailbox, key = env.key) => env.store.listMailboxMessages({ apiKey: key, mailboxId: mailbox.id });
  return { ...env, send, box, list };
}

both(test, 'rules file, label, mark and hold matching mail', async (t, start) => {
  const { store, key, otherKey, send, box, list } = await setup(t, start);
  const inbox = await box('in@a.test');
  await store.createRule({ apiKey: key, from: 'NEWS@', folder: 'news', labels: ['bulk'], read: true });
  await store.createRule({ apiKey: key, mailboxId: inbox.id, subject: 'factura', labels: ['money'] });
  const hold = await store.createRule({ apiKey: key, subject: 'lottery', quarantine: true });
  for (const data of [mime('Factura de enero', 'news@shop.test'), mime('You won the LOTTERY'), mime('plain')]) assert.match(await send('in@a.test', data), /^250/);
  const bySubject = Object.fromEntries((await list(inbox)).map((item) => [item.subject, item]));
  const bill = bySubject['Factura de enero'];
  assert.deepEqual([bill.folder, bill.labels.toSorted(), bill.read, bill.status, bill.scan], ['news', ['bulk', 'money'], true, 'accepted', 'not_scanned']);
  assert.equal(bySubject['You won the LOTTERY'].status, 'quarantined');
  assert.deepEqual([bySubject.plain.folder, bySubject.plain.labels, bySubject.plain.read], ['inbox', [], false]);

  const held = bySubject['You won the LOTTERY'].id;
  await assert.rejects(async () => store.releaseMessage({ apiKey: otherKey, id: held }), /not found/);
  assert.equal((await store.releaseMessage({ apiKey: key, id: held })).status, 'accepted');
  await assert.rejects(async () => store.releaseMessage({ apiKey: key, id: held }), /not quarantined/);
  assert.ok((await store.listAuditEvents({ apiKey: key })).some((event) => event.action === 'releaseMessage' && event.target === held && event.outcome === 'ok'));

  assert.equal((await store.listRules({ apiKey: key })).length, 3);
  assert.deepEqual(await store.listRules({ apiKey: otherKey }), []);
  await assert.rejects(async () => store.deleteRule({ apiKey: otherKey, id: hold.id }), /not found/);
  await assert.rejects(async () => store.createRule({ apiKey: otherKey, mailboxId: inbox.id, subject: 'a', read: true }), /mailbox not found/);
  for (const bad of [{ read: true }, { from: 'a' }, { from: 'a', quarantine: 'yes' }, { subject: '', read: true }]) {
    await assert.rejects(async () => store.createRule({ apiKey: key, ...bad }), (error) => error.statusCode === 400);
  }
  await store.deleteRule({ apiKey: key, id: hold.id });
  assert.match(await send('in@a.test', mime('lottery again')), /^250/);
  assert.equal((await list(inbox)).find((item) => item.subject === 'lottery again').status, 'accepted');
});

both(test, 'postmaster and abuse always land somewhere, other names only with a catch-all', async (t, start, backend) => {
  const env = await setup(t, start);
  const { store, key, otherKey, send, box, list } = env;
  assert.match(await send('postmaster@a.test', mime('nobody home')), /^550/);
  const first = await box('first@a.test');
  const rest = await box('rest@a.test');
  // Two mailboxes of the same millisecond: the first one created is still the oldest.
  if (backend === 'sqlite') await env.query("UPDATE mailboxes SET created_at='2026-01-01T00:00:00.000Z' RETURNING id");
  assert.match(await send('postmaster@a.test', mime('pm')), /^250/);
  assert.match(await send('abuse@a.test', mime('ab')), /^250/);
  assert.match(await send('typo@a.test', mime('lost')), /^550/);
  assert.match(await send('postmaster@unproven.test', mime('no')), /^550/);
  assert.equal((await list(first)).length, 2);
  await store.setDomainRouting({ apiKey: key, domain: 'A.test', catchAllMailboxId: rest.id });
  assert.match(await send('typo@a.test', mime('caught')), /^250/);
  assert.match(await send('first@a.test', mime('exact')), /^250/);
  assert.match(await send('abuse@a.test', mime('to catch-all')), /^250/);
  assert.deepEqual((await list(rest)).map((item) => item.subject).toSorted(), ['caught', 'to catch-all']);
  await store.setDomainRouting({ apiKey: key, domain: 'a.test', catchAllMailboxId: rest.id, postmasterMailboxId: first.id });
  assert.match(await send('postmaster@a.test', mime('chosen')), /^250/);
  assert.ok((await list(first)).some((item) => item.subject === 'chosen'));
  assert.deepEqual(await store.listDomainRouting({ apiKey: key }), [{ domain: 'a.test', catchAllMailboxId: rest.id, postmasterMailboxId: first.id }]);
  await assert.rejects(async () => store.setDomainRouting({ apiKey: otherKey, domain: 'a.test' }), /not been verified/);
  await assert.rejects(async () => store.setDomainRouting({ apiKey: key, domain: 'a.test', catchAllMailboxId: 'nope' }), /mailbox not found/);
  await store.deleteMailbox({ apiKey: key, id: rest.id });
  assert.match(await send('typo@a.test', mime('gone')), /^550/);
});

both(test, 'a scanner holds what it flags and a failing one defers the delivery', async (t, start) => {
  const scanner = { scan: async (raw) => {
    const text = raw.toString();
    if (text.includes('BOOM')) throw new Error('down');
    return { verdict: text.includes('VIRUS') ? 'infected' : text.includes('JUNK') ? 'spam' : text.includes('ODD') ? 'maybe' : 'clean' };
  } };
  const { store, key, send, box, list } = await setup(t, start, { scanner });
  const inbox = await box('in@a.test');
  for (const subject of ['ok', 'JUNK', 'VIRUS']) assert.match(await send('in@a.test', mime(subject)), /^250/);
  for (const subject of ['BOOM', 'ODD']) assert.match(await send('in@a.test', mime(subject)), /^4/);
  const stored = Object.fromEntries((await list(inbox)).map((item) => [item.subject, item]));
  assert.deepEqual(Object.keys(stored).toSorted(), ['JUNK', 'VIRUS', 'ok']);
  assert.deepEqual([stored.ok.scan, stored.ok.status, stored.JUNK.status, stored.VIRUS.scan, stored.VIRUS.status], ['clean', 'accepted', 'quarantined', 'infected', 'quarantined']);
  await assert.rejects(async () => store.releaseMessage({ apiKey: key, id: stored.VIRUS.id }), /infected/);
  await assert.rejects(async () => store.listAttachments({ apiKey: key, id: stored.VIRUS.id }), /infected/);
  await assert.rejects(async () => store.forwardMessage({ apiKey: key, id: stored.VIRUS.id, to: ['z@remote.test'] }), /quarantined/);
  assert.equal((await store.releaseMessage({ apiKey: key, id: stored.JUNK.id })).status, 'accepted');
});

both(test, 'the HTTP API manages rules, routing and release', async (t, start) => {
  const { store, key, send, box, list } = await setup(t, start);
  const inbox = await box('in@a.test');
  const server = await store.listen();
  const call = async (path, method = 'GET', body) => {
    const response = await fetch(`http://127.0.0.1:${server.port}/api/v1/${path}`, { method, headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    return [response.status, await response.json()];
  };
  const [status, rule] = await call('rules', 'POST', { subject: 'hold', quarantine: true });
  assert.equal(status, 201);
  assert.equal((await call('rules'))[1].data.length, 1);
  assert.equal((await call('domain-routing', 'POST', { domain: 'a.test', catchAllMailboxId: inbox.id }))[0], 200);
  assert.equal((await call('domain-routing'))[1].data[0].catchAllMailboxId, inbox.id);
  assert.match(await send('anything@a.test', mime('hold me')), /^250/);
  const [{ id }] = await list(inbox);
  assert.equal((await call(`inbound/${id}/release`, 'POST', {}))[0], 200);
  assert.equal((await call(`rules/${rule.id}`, 'DELETE'))[0], 200);
});

test('the new tables are added to a database that already holds mail', async (t) => {
  const { Postry } = await import('../../../src/index.js');
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-up3-'));
  discard(dataDir);
  let engine = await Postry.create({ dataDir });
  const tenant = engine.createTenant({ name: 'a' });
  const project = engine.createProject({ tenantId: tenant.id, name: 'a' });
  const { secret } = engine.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'a' });
  engine.db.exec('ALTER TABLE inbound_messages DROP COLUMN scan_status; DROP TABLE inbound_rules; DROP TABLE domain_routing; DELETE FROM schema_migrations WHERE version=16');
  await engine.close();
  engine = await Postry.create({ dataDir });
  t.after(() => engine.close());
  assert.deepEqual(engine.listRules({ apiKey: secret }), []);
  assert.deepEqual(engine.listDomainRouting({ apiKey: secret }), []);
});
