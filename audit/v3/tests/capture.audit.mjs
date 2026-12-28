// V3: local capture reaches local mailboxes (POSTRY-030) without crossing projects.
import test from 'node:test';
import assert from 'node:assert/strict';
import { PostgresStore } from '../../../src/postgres-store.js';
import { account, fixture, message, prove, resolverFor } from '../../v2/tests/helpers.mjs';

test('sqlite: a captured message appears in the recipient mailbox, by address or alias, once', async (t) => {
  const { mail, key, txt } = await fixture(t);
  const box = mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  mail.createAlias({ apiKey: key.secret, mailboxId: box.id, address: 'also@a.test' });
  const other = account(mail, 'b');
  await prove(mail, other.key, 'b.test', txt);
  const foreign = mail.createMailbox({ apiKey: other.key.secret, address: 'in@b.test' });
  mail.send(message(key.secret, { to: ['in@a.test', 'ALSO@a.test', 'in@b.test'], subject: 'hi', text: 'captured' }));
  mail.processNext();
  const [received, ...extra] = mail.listMailboxMessages({ apiKey: key.secret, mailboxId: box.id });
  assert.deepEqual([received.subject, received.text, extra.length], ['hi', 'captured', 0]);
  assert.equal(mail.listMailboxMessages({ apiKey: other.key.secret, mailboxId: foreign.id }).length, 0);
});

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
test('postgres: a captured message appears in the recipient mailbox', { skip: connectionString ? false : 'no PostgreSQL' }, async (t) => {
  const txt = new Map();
  const store = new PostgresStore({ connectionString, domainResolver: resolverFor(txt), encryption: { activeKey: 'k', keys: { k: Buffer.alloc(32, 7) } } });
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
  const box = await store.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  await store.send(message(key.secret, { to: ['in@a.test'], text: 'captured' }));
  const job = await store.claimMessage();
  await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
  const received = await store.listMailboxMessages({ apiKey: key.secret, mailboxId: box.id });
  assert.deepEqual(received.map((item) => item.text), ['captured']);
});
