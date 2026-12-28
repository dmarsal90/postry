import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../src/index.js';
import { createVault, encryptionContext } from '../src/vault.js';
import { sendSmtp } from '../src/smtp-transport.js';

const key = Buffer.alloc(32, 0x42);
const encryption = { activeKey: 'k1', keys: { k1: key } };

function legacyPe1(text) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from('k1'));
  const body = Buffer.concat([cipher.update(Buffer.from(text)), cipher.final()]);
  return `\u0001pe1:k1:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64')}`;
}

test('vault binds pe2 ciphertext to its table, row and field context', () => {
  const vault = createVault(encryption);
  const first = encryptionContext('drafts', 'draft-a', 'text_body', 'tenant-a', 'project-a');
  const second = encryptionContext('drafts', 'draft-b', 'text_body', 'tenant-a', 'project-a');
  const sealed = vault.seal('private body', first);
  assert.match(sealed, /^\u0001pe2:k1:/);
  assert.equal(vault.open(sealed, first), 'private body');
  assert.throws(() => vault.open(sealed, second));
  assert.throws(() => vault.open(sealed, encryptionContext('drafts', 'draft-a', 'html_body', 'tenant-a', 'project-a')));
  assert.throws(() => vault.open(sealed, encryptionContext('drafts', 'draft-a', 'text_body', 'tenant-b', 'project-a')));
});

test('vault reads legacy pe1 and reencrypts it using pe2 context', () => {
  const vault = createVault(encryption);
  const context = encryptionContext('drafts', 'legacy-id', 'text_body', 'tenant-a', 'project-a');
  const old = legacyPe1('legacy value');
  assert.equal(vault.open(old, context), 'legacy value');
  assert.equal(vault.stale(old), true);
  const current = vault.seal(vault.open(old, context), context);
  assert.equal(vault.stale(current), false);
  assert.equal(vault.open(current, context), 'legacy value');
  const rawContext = encryptionContext('inbound_messages', 'raw-row', 'raw_mime', 'tenant-a', 'project-a');
  const raw = vault.sealBytes(Buffer.from('raw MIME'), rawContext);
  assert.equal(vault.openBytes(raw, rawContext).toString(), 'raw MIME');
  assert.throws(() => vault.openBytes(raw, encryptionContext('inbound_messages', 'other-row', 'raw_mime', 'tenant-a', 'project-a')));
});

test('encrypted SQLite SMTP reception binds MIME and parsed fields and survives restart', async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-vault-inbound-'));
  let store;
  try {
    store = await Postry.create({ mode: 'local', dataDir, encryption });
    const tenant = store.createTenant({ id: 'local', name: 'vault inbound tenant' });
    const project = store.createProject({ tenantId: tenant.id, name: 'vault inbound project' });
    const apiKey = store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'vault inbound key' });
    store.createDomain({ apiKey: apiKey.secret, domain: 'dev.test' });
    const mailbox = store.createMailbox({ apiKey: apiKey.secret, address: 'inbox@dev.test' });
    const outgoing = store.send({ apiKey: apiKey.secret, from: 'sender@dev.test', to: [mailbox.address],
      subject: 'encrypted local capture', text: 'sealed outbound body' });
    assert.equal(store.processNext().id, outgoing.id);
    assert.equal(store.listMailboxMessages({ apiKey: apiKey.secret, mailboxId: mailbox.id })[0].text.trim(), 'sealed outbound body');
    const listener = await store.listenSmtp({ port: 0 });
    try {
      const result = await sendSmtp({ host: '127.0.0.1', port: listener.port,
        sender: 'sender@dev.test', recipients: [mailbox.address],
        message: 'From: sender@dev.test\r\nTo: inbox@dev.test\r\nSubject: encrypted inbound\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nsealed MIME\r\n' });
      assert.deepEqual(result.accepted, [mailbox.address]);
      const received = store.listMailboxMessages({ apiKey: apiKey.secret, mailboxId: mailbox.id });
      assert.equal(received[0].text.trim(), 'sealed MIME');
      const stored = store.db.prepare('SELECT id,text_body,raw_mime FROM inbound_messages WHERE id=?').get(received[0].id);
      assert.match(stored.text_body, /^\u0001pe2:/);
      assert.equal(Buffer.from(stored.raw_mime).subarray(0, 5).toString('latin1'), '\u0001pe2:');
      await store.close();
      store = await Postry.create({ mode: 'local', dataDir, encryption });
      const afterRestart = store.listMailboxMessages({ apiKey: apiKey.secret, mailboxId: mailbox.id });
      assert.ok(afterRestart.some((entry) => entry.text.trim() === 'sealed MIME'));
      assert.ok(afterRestart.some((entry) => entry.text.trim() === 'sealed outbound body'));
    } finally {
      await listener.close();
    }
  } finally {
    await store?.close();
    await rm(dataDir, { recursive: true, force: true });
  }
});

test('SQLite reencrypt upgrades pe1 drafts, rejects field swaps and survives restart', async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-vault-context-'));
  let store;
  try {
    store = await Postry.create({ dataDir, encryption });
    const tenant = store.createTenant({ name: 'vault context tenant' });
    const project = store.createProject({ tenantId: tenant.id, name: 'vault context project' });
    const apiKey = store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'vault context key' });
    const draft = store.saveDraft({ apiKey: apiKey.secret, from: 'sender@local.test', to: [], subject: 'context', text: 'legacy body', html: 'separate field' });
    store.db.prepare('UPDATE drafts SET text_body=? WHERE id=?').run(legacyPe1('legacy body'), draft.id);
    assert.deepEqual(store.reencrypt(), { rows: 1 });
    assert.equal(store.getDraft({ apiKey: apiKey.secret, id: draft.id }).text, 'legacy body');
    const originalHtml = store.db.prepare('SELECT html_body FROM drafts WHERE id=?').get(draft.id).html_body;
    store.db.prepare('UPDATE drafts SET html_body=text_body WHERE id=?').run(draft.id);
    assert.throws(() => store.getDraft({ apiKey: apiKey.secret, id: draft.id }));
    store.db.prepare('UPDATE drafts SET html_body=? WHERE id=?').run(originalHtml, draft.id);
    await store.close();
    store = await Postry.create({ dataDir, encryption });
    assert.equal(store.getDraft({ apiKey: apiKey.secret, id: draft.id }).html, 'separate field');
  } finally {
    await store?.close();
    await rm(dataDir, { recursive: true, force: true });
  }
});
