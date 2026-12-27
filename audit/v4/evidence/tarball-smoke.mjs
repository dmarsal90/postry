import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from 'postry';
const records = new Map();
const dataDir = await mkdtemp(join(tmpdir(), 'postry-tarball-smoke-'));
const mail = await Postry.create({
  mode: 'local',
  dataDir,
  domainResolver: { resolveTxt: async (name) => records.has(name) ? [[records.get(name)]] : [] },
});
try {
  const tenant = mail.createTenant({ name: 'clean' });
  const project = mail.createProject({ tenantId: tenant.id, name: 'smoke' });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'smoke' });
  const domain = mail.createDomain({ apiKey: key.secret, domain: 'local.test' });
  records.set(domain.verificationRecord.name, domain.verificationRecord.value);
  await mail.verifyDomain({ apiKey: key.secret, domain: domain.domain });
  const mailbox = mail.createMailbox({ apiKey: key.secret, address: 'inbox@local.test' });
  const message = mail.send({ apiKey: key.secret, from: 'hello@local.test', to: [mailbox.address], subject: 'Tarball smoke', text: 'local only' });
  const capture = mail.processNext();
  const received = mail.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id });
  if (capture?.status !== 'captured_local' || received.length !== 1 || received[0].subject !== 'Tarball smoke') {
    throw new Error(JSON.stringify({ capture, receivedCount: received.length }));
  }
  console.log(JSON.stringify({ sdk: 'PASS', localMailboxCapture: 'PASS', captureStatus: capture.status, receivedCount: received.length, messageId: message.id }));
} finally {
  await mail.close();
  await rm(dataDir, { recursive: true, force: true });
}
