// V3: delivery outcomes, on SQLite and PostgreSQL alike. Loopback only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresStore } from '../../../src/postgres-store.js';
import { deliver, fixture, message, resolverFor, sink } from '../../v2/tests/helpers.mjs';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const loopbackMx = async () => [{ exchange: '127.0.0.1', priority: 1 }];

async function sqlite(t, smtpTransport) {
  const { mail, key } = await fixture(t, { smtpTransport });
  return {
    mail, key,
    send: (extra) => mail.send(message(key.secret, extra)),
    deliver: () => mail.deliverNext(),
    resolve: (id, action) => mail.resolveDelivery({ apiKey: key.secret, id, action }),
    rows: async (table) => mail.db.prepare(`SELECT * FROM ${table}`).all(),
    age: async (ms) => { mail.db.prepare('UPDATE jobs SET created_at=?').run(new Date(Date.now() - ms).toISOString()); },
    crashAfterClaim: async () => { const job = mail.claimJob({ leaseMs: 100 }); return job; },
    markSending: async () => { mail.db.prepare("INSERT INTO delivery_recipients(tenant_id,project_id,message_id,recipient,status,attempts,updated_at) SELECT tenant_id,project_id,message_id,'r@remote.test','sending',0,created_at FROM jobs").run(); mail.db.prepare("UPDATE jobs SET lease_expires_at='2000-01-01T00:00:00.000Z'").run(); },
  };
}

async function postgres(t, smtpTransport) {
  const txt = new Map();
  const store = new PostgresStore({ connectionString, smtpTransport, domainResolver: resolverFor(txt) });
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  await store.pool.query('TRUNCATE postry_mailbox_addresses');
  t.after(() => store.close());
  const tenant = await store.createTenant({ name: 'a' });
  const project = await store.createProject({ tenantId: tenant.id, name: 'a' });
  const key = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'a' });
  const created = await store.createDomain({ apiKey: key.secret, domain: 'a.test' });
  txt.set(created.verificationRecord.name, created.verificationRecord.value);
  await store.verifyDomain({ apiKey: key.secret, domain: 'a.test' });
  const table = { jobs: 'postry_jobs', messages: 'postry_messages', delivery_recipients: 'postry_delivery_recipients' };
  return {
    key,
    send: (extra) => store.send(message(key.secret, extra)),
    deliver: () => store.deliverNext(),
    resolve: (id, action) => store.resolveDelivery({ apiKey: key.secret, id, action }),
    rows: async (name) => (await store.pool.query(`SELECT * FROM ${table[name]}`)).rows,
    age: async (ms) => { await store.pool.query('UPDATE postry_jobs SET created_at=clock_timestamp()-($1 * interval \'1 millisecond\')', [ms]); },
    crashAfterClaim: async () => store.claimMessage({ leaseMs: 100 }),
    markSending: async () => {
      const job = (await store.pool.query('SELECT * FROM postry_jobs')).rows[0];
      await store.pool.query(`INSERT INTO postry_delivery_recipients(tenant_id,project_id,message_id,recipient,status) VALUES($1,$2,$3,'r@remote.test','sending')`,
        [job.tenant_id, job.project_id, job.payload.messageId]);
      await store.pool.query("UPDATE postry_jobs SET lease_expires_at=clock_timestamp()-interval '1 second'");
    },
  };
}

const HOUR = 3_600_000;
for (const [backend, make, options] of [['sqlite', sqlite, {}], ['postgres', postgres, { skip: connectionString ? false : 'no PostgreSQL' }]]) {
  const relay = (port, extra = {}) => ({ host: '127.0.0.1', port, retryDelayMs: 0, ...extra });
  const direct = (port) => ({ direct: true, port, retryDelayMs: 0, allowPrivateMx: true, mxResolver: loopbackMx });

  for (const [mode, transport] of [['relay', relay], ['direct', direct]]) {
    test(`${backend} ${mode}: a lost reply after DATA is held, never resent`, options, async (t) => {
      const smtp = await sink(t, { dropAfterData: true });
      const env = await make(t, transport(smtp.port));
      await env.send();
      assert.equal((await env.deliver()).status, 'delivery_uncertain');
      for (let i = 0; i < 3; i += 1) await env.deliver();
      assert.equal(smtp.received.length, 1);
      assert.equal((await env.rows('messages'))[0].status, 'delivery_uncertain');
      assert.equal((await env.rows('jobs'))[0].status, 'delivery_uncertain');
    });
  }

  for (const [action, expected, copies] of [['accepted', 'accepted_by_smtp', 1], ['bounced', 'bounced', 1], ['retry', 'delivery_uncertain', 2]]) {
    test(`${backend}: an uncertain delivery can be resolved as ${action}`, options, async (t) => {
      const smtp = await sink(t, { dropAfterData: true });
      const env = await make(t, relay(smtp.port));
      const { id } = await env.send();
      await env.deliver();
      await env.resolve(id, action);
      await env.deliver();
      assert.equal((await env.rows('messages'))[0].status, expected);
      assert.equal(smtp.received.length, copies);
    });
  }

  test(`${backend}: a worker that died while transmitting leaves the message uncertain`, options, async (t) => {
    const smtp = await sink(t);
    const env = await make(t, relay(smtp.port));
    await env.send();
    await env.crashAfterClaim();
    await env.markSending();
    assert.equal((await env.deliver()).status, 'delivery_uncertain');
    assert.equal(smtp.received.length, 0);
  });

  test(`${backend}: a 550 after DATA bounces at once`, options, async (t) => {
    const smtp = await sink(t, { delayMs: 0, rcpt: '550 no such user' });
    const env = await make(t, relay(smtp.port));
    await env.send();
    assert.equal((await env.deliver()).status, 'bounced');
    assert.equal((await env.rows('delivery_recipients'))[0].status, 'bounced');
  });

  test(`${backend}: a deferred recipient is still retried after 40 attempts inside the window`, options, async (t) => {
    const smtp = await sink(t, { rcpt: '451 later' });
    const env = await make(t, relay(smtp.port));
    await env.send();
    for (let i = 0; i < 40; i += 1) await env.deliver();
    assert.equal((await env.rows('jobs'))[0].status, 'queued');
    await env.age(73 * HOUR);
    assert.equal((await env.deliver()).status, 'bounced');
    assert.equal((await env.rows('delivery_recipients'))[0].status, 'bounced');
  });

  test(`${backend}: an old job that was never attempted is attempted, not discarded`, options, async (t) => {
    const smtp = await sink(t);
    const env = await make(t, relay(smtp.port));
    await env.send();
    await env.age(100 * HOUR);
    assert.equal((await env.deliver()).status, 'accepted_by_smtp');
  });

  test(`${backend}: a partly accepted message that exhausts its retries ends as partial_bounce`, options, async (t) => {
    const smtp = await sink(t);
    const env = await make(t, { ...direct(smtp.port), maxAttempts: 2,
      mxResolver: async (domain) => { return [{ exchange: domain === 'ok.test' ? '127.0.0.1' : '.', priority: 1 }]; } });
    await env.send({ to: ['r@ok.test', 'r@down.test'] });
    await env.deliver();
    assert.equal((await env.rows('messages'))[0].status, 'partial_bounce');
  });
}

test('a DSN is applied only when it carries the token of that message', async (t) => {
  const smtp = await sink(t);
  const env = await sqlite(t, { host: '127.0.0.1', port: smtp.port });
  env.mail.createMailbox({ apiKey: env.key.secret, address: 'in@a.test' });
  const { id } = env.send();
  await env.deliver();
  const receiver = await env.mail.listenSmtp();
  const dsn = (reference) => ['Content-Type: multipart/report; report-type=delivery-status; boundary=b', '', '--b',
    'Content-Type: message/delivery-status', '', 'Final-Recipient: rfc822; r@remote.test', 'Action: failed', 'Status: 5.1.1', '--b',
    'Content-Type: text/rfc822-headers', '', `Message-ID: <${reference}@postry.local>`, '--b--'].join('\r\n');
  const status = () => env.mail.db.prepare('SELECT status FROM messages WHERE id=?').get(id).status;
  for (const forged of [id, `${id}.${'0'.repeat(32)}`]) {
    await deliver(receiver.port, { from: '', data: dsn(forged) });
    assert.equal(status(), 'accepted_by_smtp');
  }
  const sent = smtp.received[0].match(/^Message-ID: <([^@>]+)@postry\.local>/im)[1];
  await deliver(receiver.port, { from: '', data: dsn(sent) });
  assert.equal(status(), 'bounced');
});
