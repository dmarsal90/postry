// V6-001 end to end: V4 sources (argv[2]) receive mail that imitates sealed values; the current sources must read it.
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';

const old = resolve(process.argv[2] ?? 'base/v4');
const OldPostry = (await import(join(old, 'src/index.js'))).Postry;
const OldPostgres = (await import(join(old, 'src/postgres-store.js'))).PostgresStore;
const txt = new Map();
const domainResolver = { resolveTxt: async (name) => [[txt.get(name)]] };
const poison = [`\u0001pe2:not-sealed`, `\u0001pe2:k:${'A'.repeat(60)}`];

function smtp(port, rcpt, body) {
  const steps = ['EHLO x', 'MAIL FROM:<a@sender.test>', `RCPT TO:<${rcpt}>`, 'DATA', `From: a@sender.test\r\nTo: ${rcpt}\r\nSubject: p\r\nContent-Type: text/plain\r\n\r\n${body}\r\n.`, 'QUIT'];
  return new Promise((done, fail) => {
    const socket = connect(port, '127.0.0.1');
    let buffer = '';
    socket.setEncoding('utf8').on('error', fail).on('end', done).on('data', (chunk) => {
      buffer += chunk;
      if (!/^\d{3} .*\r\n$/m.test(buffer)) return;
      if (/^[45]\d\d /m.test(buffer)) fail(new Error(buffer));
      buffer = '';
      if (steps.length) socket.write(`${steps.shift()}\r\n`);
    });
  });
}

async function run(backend, open) {
  let mail = await open(false);
  const tenant = await mail.createTenant({ name: 't' });
  const project = await mail.createProject({ tenantId: tenant.id, name: 'p' });
  const key = (await mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' })).secret;
  const domain = await mail.createDomain({ apiKey: key, domain: 'poison.test' });
  txt.set(domain.verificationRecord.name, domain.verificationRecord.value);
  await mail.verifyDomain({ apiKey: key, domain: 'poison.test', resolver: domainResolver });
  const box = await mail.createMailbox({ apiKey: key, address: 'in@poison.test' });
  const server = await mail.listenSmtp({ host: '127.0.0.1', port: 0 });
  for (const body of poison) await smtp(server.port, 'in@poison.test', body);
  await server.close();
  await mail.close();

  mail = await open(true);
  const listed = await mail.listMailboxMessages({ apiKey: key, mailboxId: box.id });
  assert.deepEqual(listed.map((item) => item.text.trimEnd()).sort(), [...poison].sort());
  await mail.close();
  console.log(`${backend}: mail poisoned under V4 is readable after the upgrade`);
}

const dataDir = await mkdtemp(join(tmpdir(), 'postry-poison-'));
await run('sqlite', (upgraded) => (upgraded ? Postry : OldPostry).create({ dataDir, domainResolver }));
await rm(dataDir, { recursive: true, force: true });
await run('postgres', async (upgraded) => {
  const store = new (upgraded ? PostgresStore : OldPostgres)({ connectionString: process.env.POSTRY_TEST_POSTGRES_URL, domainResolver });
  await store.migrate();
  return store;
});
