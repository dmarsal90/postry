import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { createHash, createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { Postry } from '../src/index.js';
import { PostryClient } from '../src/client.js';
import { sendSmtp } from '../src/smtp-transport.js';
import { createDkimSigner, verifyDkim } from '../src/dkim.js';
import { createMimeMessage } from '../src/mime.js';
import { diagnoseDomain } from '../src/domain-diagnostics.js';
import { assertProviderAdapter, providerAdapterContracts } from '../src/provider-adapters.js';

async function fixture(t, options = {}) {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-test-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const txt = new Map();
  const domainResolver = { resolveTxt: async (name) => {
    if (!txt.has(name)) throw Object.assign(new Error('missing'), { code: 'ENODATA' });
    return [[txt.get(name)]];
  } };
  const mail = await Postry.create({ mode: 'local', dataDir, domainResolver, ...options });
  t.after(() => mail.close());
  const tenant = mail.createTenant({ name: 'test' });
  const project = mail.createProject({ tenantId: tenant.id, name: 'suite' });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'test-key' });
  await verifyDomain(mail, key, 'example.test', txt);
  await verifyDomain(mail, key, 'local.test', txt);
  await verifyDomain(mail, key, 'address.test', txt);
  return { dataDir, mail, tenant, project, key, txt };
}

async function verifyDomain(mail, key, domain, txt) {
  const created = mail.createDomain({ apiKey: key.secret, domain });
  txt.set(created.verificationRecord.name, created.verificationRecord.value);
  await mail.verifyDomain({ apiKey: key.secret, domain });
}

const payload = (apiKey, extra = {}) => ({
  apiKey,
  from: 'sender@example.test',
  to: ['reader@example.test'],
  subject: 'Local test',
  text: 'Captured without public delivery.',
  ...extra,
});

test('domain diagnostics report MX, SPF and DMARC from injected DNS results', async () => {
  const result = await diagnoseDomain('Example.COM.', {
    resolveMx: async (domain) => {
      assert.equal(domain, 'example.com');
      return [{ exchange: 'mx2.example.com', priority: 20 }, { exchange: 'mx1.example.com', priority: 10 }];
    },
    resolveTxt: async (name) => name.startsWith('_dmarc.')
      ? [['v=DMARC1', '; p=reject']]
      : name.startsWith('mail._domainkey.')
        ? [['v=DKIM1; k=rsa; p=fixture-public-key']]
        : [['google-site-verification=fixture'], ['v=spf1', ' include:example.net -all']],
  }, { dkimSelectors: ['mail', 'MAIL'] });
  assert.equal(result.domain, 'example.com');
  assert.deepEqual(result.mx.records.map((record) => record.exchange), ['mx1.example.com', 'mx2.example.com']);
  assert.deepEqual(result.spf, { status: 'present', record: 'v=spf1 include:example.net -all' });
  assert.deepEqual(result.dmarc, { status: 'present', record: 'v=DMARC1; p=reject' });
  assert.deepEqual(result.dkim, { mail: { status: 'present', record: 'v=DKIM1; k=rsa; p=fixture-public-key' } });
  assert.match(result.note, /does not validate/);
});

test('domain diagnostics distinguish missing and temporary DNS errors', async () => {
  const missing = await diagnoseDomain('example.test', {
    resolveMx: async () => { throw Object.assign(new Error('absent'), { code: 'ENODATA' }); },
    resolveTxt: async () => { throw Object.assign(new Error('absent'), { code: 'ENODATA' }); },
  });
  assert.equal(missing.mx.status, 'missing');
  assert.equal(missing.spf.status, 'missing');
  assert.equal(missing.dmarc.status, 'missing');

  const unavailable = await diagnoseDomain('example.test', {
    resolveMx: async () => { throw Object.assign(new Error('offline'), { code: 'ETIMEOUT' }); },
    resolveTxt: async () => { throw Object.assign(new Error('offline'), { code: 'ETIMEOUT' }); },
  });
  assert.deepEqual(unavailable.mx, { status: 'error', code: 'ETIMEOUT', records: [] });
  assert.deepEqual(unavailable.spf, { status: 'error', code: 'ETIMEOUT', records: [] });
  assert.deepEqual(unavailable.dmarc, { status: 'error', code: 'ETIMEOUT', records: [] });
});

test('domain diagnostics reject invalid DNS names before lookup', async () => {
  await assert.rejects(diagnoseDomain('bad domain', { resolveMx: async () => [] }), /valid DNS name/);
  await assert.rejects(diagnoseDomain('example.test', {}, { dkimSelectors: ['bad selector'] }), /valid DNS label/);
});

test('creates tenant, project and key; key secret is not stored in the database', async (t) => {
  const { mail, key } = await fixture(t);
  assert.match(key.secret, /^ptry_/);
  const stored = mail.db.prepare('SELECT digest FROM api_keys WHERE id=?').get(key.id).digest;
  assert.equal(Buffer.from(stored).includes(Buffer.from(key.secret)), false);
});

test('domain ownership requires the project TXT challenge before mailbox or sender use', async (t) => {
  const { mail, key, txt } = await fixture(t);
  const domain = mail.createDomain({ apiKey: key.secret, domain: 'owned.test' });
  assert.equal(domain.verified, false);
  assert.throws(() => mail.createMailbox({ apiKey: key.secret, address: 'inbox@owned.test' }), { statusCode: 403 });
  assert.throws(() => mail.send(payload(key.secret, { from: 'sender@owned.test' })), { statusCode: 403 });
  txt.set(domain.verificationRecord.name, 'postry-verification=wrong-token');
  await assert.rejects(mail.verifyDomain({ apiKey: key.secret, domain: 'owned.test' }), { statusCode: 403 });
  txt.set(domain.verificationRecord.name, domain.verificationRecord.value);
  assert.equal((await mail.verifyDomain({ apiKey: key.secret, domain: 'owned.test' })).verified, true);
  assert.equal(mail.createMailbox({ apiKey: key.secret, address: 'inbox@owned.test' }).address, 'inbox@owned.test');
  assert.equal(mail.send(payload(key.secret, { from: 'sender@owned.test' })).status, 'queued');
  assert.throws(() => mail.createDomain({ apiKey: key.secret, domain: 'owned.test' }), { statusCode: 409 });
});

test('migrates the original completed-job schema without losing data', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-legacy-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const db = new DatabaseSync(join(dataDir, 'postry.sqlite'));
  db.exec(`
    CREATE TABLE tenants(id TEXT PRIMARY KEY,name TEXT NOT NULL,created_at TEXT NOT NULL);
    CREATE TABLE projects(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,name TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(tenant_id,id));
    CREATE TABLE messages(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,from_address TEXT NOT NULL,to_json TEXT NOT NULL,
      subject TEXT NOT NULL,text_body TEXT NOT NULL,html_body TEXT NOT NULL,status TEXT NOT NULL,idempotency_key TEXT,payload_hash TEXT NOT NULL,
      created_at TEXT NOT NULL,UNIQUE(tenant_id,project_id,id));
    CREATE TABLE jobs(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,message_id TEXT NOT NULL,status TEXT NOT NULL,
      created_at TEXT NOT NULL,completed_at TEXT NOT NULL);
    CREATE TABLE inbound_messages(id TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,project_id TEXT NOT NULL,mailbox_id TEXT NOT NULL,
      envelope_from TEXT,subject TEXT NOT NULL,text_body TEXT NOT NULL,html_body TEXT NOT NULL,raw_mime BLOB NOT NULL,created_at TEXT NOT NULL);
    INSERT INTO tenants VALUES('tenant-old','old','2026-01-01T00:00:00.000Z');
    INSERT INTO projects VALUES('project-old','tenant-old','old','2026-01-01T00:00:00.000Z');
    INSERT INTO messages VALUES('message-old','tenant-old','project-old','a@example.test','["b@example.test"]','old','body','',
      'captured_local',NULL,'old-hash','2026-01-01T00:00:00.000Z');
    INSERT INTO jobs VALUES('job-old','tenant-old','project-old','message-old','completed_local_capture',
      '2026-01-01T00:00:00.000Z','2026-01-01T00:00:00.000Z');
  `);
  db.close();
  const mail = await Postry.create({ dataDir });
  t.after(() => mail.close());
  const migrated = mail.db.prepare('SELECT status,attempts,available_at,completed_at FROM jobs WHERE id=?').get('job-old');
  assert.equal(migrated.status, 'completed_local_capture');
  assert.equal(migrated.attempts, 0);
  assert.equal(migrated.available_at, '2026-01-01T00:00:00.000Z');
  assert.equal(migrated.completed_at, '2026-01-01T00:00:00.000Z');
  assert.deepEqual(mail.db.prepare('PRAGMA table_info(inbound_messages)').all().map((column) => column.name).slice(-10),
    ['status', 'auth_results_json', 'message_id_header', 'in_reply_to', 'references_json', 'from_address', 'seen_at', 'folder', 'labels_json', 'scan_status']);
});

test('address registry migration preserves global mailbox and alias uniqueness after restart', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-address-migration-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const txt = new Map();
  const domainResolver = { resolveTxt: async (name) => {
    if (!txt.has(name)) throw Object.assign(new Error('missing'), { code: 'ENODATA' });
    return [[txt.get(name)]];
  } };
  const first = await Postry.create({ dataDir, domainResolver });
  const tenant = first.createTenant({ name: 'owner' });
  const project = first.createProject({ tenantId: tenant.id, name: 'owner' });
  const key = first.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'owner' });
  await verifyDomain(first, key, 'address.test', txt);
  const mailbox = first.createMailbox({ apiKey: key.secret, address: 'box@address.test' });
  first.createAlias({ apiKey: key.secret, mailboxId: mailbox.id, address: 'alias@address.test' });
  first.db.exec('DROP TABLE mailbox_addresses; DELETE FROM schema_migrations WHERE version=6;');
  await first.close();

  const reopened = await Postry.create({ dataDir, domainResolver });
  t.after(() => reopened.close());
  const otherTenant = reopened.createTenant({ name: 'other' });
  const otherProject = reopened.createProject({ tenantId: otherTenant.id, name: 'other' });
  const otherKey = reopened.createApiKey({ tenantId: otherTenant.id, projectId: otherProject.id, name: 'other' });
  // Foreign addresses answer 403 whether or not they exist; the registry itself is checked through the owner.
  assert.throws(() => reopened.createMailbox({ apiKey: otherKey.secret, address: 'alias@address.test' }), { statusCode: 403 });
  assert.throws(() => reopened.createMailbox({ apiKey: key.secret, address: 'alias@address.test' }), { statusCode: 409 });
  await verifyDomain(reopened, otherKey, 'other.address.test', txt);
  const otherMailbox = reopened.createMailbox({ apiKey: otherKey.secret, address: 'other@other.address.test' });
  assert.throws(() => reopened.createAlias({ apiKey: otherKey.secret, mailboxId: otherMailbox.id, address: 'box@address.test' }), { statusCode: 403 });
  assert.throws(() => reopened.createAlias({ apiKey: key.secret, mailboxId: mailbox.id, address: 'box@address.test' }), { statusCode: 409 });
});

test('durable queue survives restart and captures idempotently', async (t) => {
  const { dataDir, mail, key } = await fixture(t);
  const first = mail.send(payload(key.secret, { idempotencyKey: 'retry-1' }));
  assert.equal(first.status, 'queued');
  assert.equal(first.duplicate, false);
  assert.deepEqual(mail.queueStats({ apiKey: key.secret }), { queued: 1 });
  await mail.close();
  const reopened = await Postry.create({ dataDir });
  t.after(() => reopened.close());
  assert.deepEqual(reopened.queueStats({ apiKey: key.secret }), { queued: 1 });
  assert.deepEqual(reopened.processNext({ workerId: 'restart-worker' }), { id: first.id, status: 'captured_local' });
  const duplicate = reopened.send(payload(key.secret, { idempotencyKey: 'retry-1' }));
  assert.deepEqual(duplicate, { id: first.id, status: 'captured_local', duplicate: true });
  const records = reopened.listMessages({ apiKey: key.secret });
  assert.equal(records.length, 1);
  assert.equal(records[0].status, 'captured_local');
  assert.equal(reopened.db.prepare('SELECT count(*) AS count FROM local_captures WHERE message_id=?').get(first.id).count, 1);
});

test('SQLite backup restores a consistent snapshot with a matching checksum', async (t) => {
  const { dataDir, mail, key } = await fixture(t);
  const message = mail.send(payload(key.secret));
  mail.processNext();
  const backup = await mail.backup({ destination: join(dataDir, 'backups', 'snapshot.sqlite') });
  assert.match(backup.sha256, /^[a-f0-9]{64}$/);
  assert.equal(backup.sha256, createHash('sha256').update(await readFile(backup.path)).digest('hex'));
  assert.ok(backup.sizeBytes > 0);
  await assert.rejects(mail.backup({ destination: backup.path }), { code: 'EEXIST' });

  const restoreDir = await mkdtemp(join(tmpdir(), 'postry-restore-'));
  t.after(() => rm(restoreDir, { recursive: true, force: true }));
  await mail.close();
  const restored = await Postry.restore({ backupPath: backup.path, dataDir: restoreDir });
  t.after(() => restored.close());
  const records = restored.listMessages({ apiKey: key.secret });
  assert.equal(records.length, 1);
  assert.equal(records[0].id, message.id);
  assert.equal(records[0].status, 'captured_local');
  assert.equal(restored.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
});

test('rejects a revoked key and rejects a key scoped to another project', async (t) => {
  const { mail, key, tenant } = await fixture(t);
  const otherProject = mail.createProject({ tenantId: tenant.id, name: 'other' });
  assert.throws(() => mail.createMailbox({ tenantId: tenant.id, projectId: otherProject.id, address: 'x@example.test', apiKey: key.secret }), { statusCode: 401 });
  assert.equal(mail.revokeApiKey({ tenantId: tenant.id, projectId: key.projectId, keyId: key.id }), true);
  assert.throws(() => mail.send(payload(key.secret)), { statusCode: 401 });
});

test('validates message header injection and payload size', async (t) => {
  const { mail, key } = await fixture(t);
  assert.throws(() => mail.send(payload(key.secret, { subject: 'hello\r\nBcc: victim@example.test' })), { statusCode: 400 });
  assert.throws(() => mail.send(payload(key.secret, { text: 'x'.repeat(1024 * 1024) })), { statusCode: 413 });
});

test('rejects deterministic header injection corpus without persisting messages', async (t) => {
  const { mail, key } = await fixture(t);
  const malformedSubjects = Array.from({ length: 128 }, (_, index) =>
    `subject-${index}${index % 2 ? '\r' : '\n'}${index % 3 ? 'Bcc' : 'To'}: target@example.test`);
  for (const subject of malformedSubjects) {
    assert.throws(() => mail.send(payload(key.secret, { subject })), { statusCode: 400 });
  }
  assert.equal(mail.listMessages({ apiKey: key.secret }).length, 0);
});

test('drafts, templates and provider contracts are scoped to the authenticated project', async (t) => {
  const { dataDir, mail: initialMail, key, tenant } = await fixture(t);
  let mail = initialMail;
  const draft = mail.saveDraft({ apiKey: key.secret, from: 'sender@example.test', subject: 'Hello {{name}}' });
  const updated = mail.saveDraft({ apiKey: key.secret, id: draft.id, from: 'sender@example.test', to: ['reader@example.test'],
    subject: 'Hello {{name}}', text: 'Hi {{name}}', html: '<p>{{name}}</p>' });
  assert.equal(updated.id, draft.id);
  await mail.close();
  mail = await Postry.create({ dataDir });
  t.after(() => mail.close());
  assert.equal(mail.getDraft({ apiKey: key.secret, id: draft.id }).text, 'Hi {{name}}');
  mail.saveTemplate({ apiKey: key.secret, name: 'welcome', subject: 'Hi {{name}}', text: 'Hello {{name}}', html: '<b>{{name}}</b>' });
  assert.deepEqual(mail.renderTemplate({ apiKey: key.secret, name: 'welcome', variables: { name: '<Ada>' } }), {
    subject: 'Hi <Ada>', text: 'Hello <Ada>', html: '<b>&lt;Ada&gt;</b>',
  });
  const sent = mail.sendDraft({ apiKey: key.secret, id: draft.id, idempotencyKey: 'draft-send-1' });
  assert.equal(sent.status, 'queued');
  assert.equal(mail.listDrafts({ apiKey: key.secret }).length, 0);
  assert.throws(() => mail.getDraft({ apiKey: key.secret, id: draft.id }), { statusCode: 404 });

  const otherProject = mail.createProject({ tenantId: tenant.id, name: 'isolated' });
  const otherKey = mail.createApiKey({ tenantId: tenant.id, projectId: otherProject.id, name: 'isolated-key' });
  assert.throws(() => mail.renderTemplate({ apiKey: otherKey.secret, name: 'welcome', variables: {} }), { statusCode: 404 });
  assert.equal(providerAdapterContracts.oauth.includes('refreshToken'), true);
  assert.doesNotThrow(() => assertProviderAdapter('smtp', { async send() {} }));
  assert.throws(() => assertProviderAdapter('imap', { async listMessages() {} }), /fetchMessage/);
});

test('sending the same SQLite draft repeatedly atomically creates one message', async (t) => {
  const { mail, key } = await fixture(t);
  const draft = mail.saveDraft({ apiKey: key.secret, from: 'sender@example.test', to: ['reader@example.test'],
    subject: 'single draft send', text: 'durable once' });
  const results = Array.from({ length: 5 }, () => mail.sendDraft({ apiKey: key.secret, id: draft.id }));
  assert.equal(results.filter((result) => result.duplicate).length, 4);
  assert.equal(mail.listMessages({ apiKey: key.secret }).length, 1);
  assert.equal(mail.db.prepare('SELECT count(*) AS count FROM draft_sends WHERE draft_id=?').get(draft.id).count, 1);
});

test('loopback API exposes scoped mailbox, queue and message flows', async (t) => {
  const { mail, tenant, key, txt } = await fixture(t);
  assert.throws(() => mail.listen({ host: '0.0.0.0' }), /loopback/);
  assert.throws(() => mail.listenSmtp({ host: '0.0.0.0' }), /allowPublicSmtp/);
  const address = await mail.listen({ port: 0 });
  t.after(() => address.close());
  const client = new PostryClient({ baseUrl: `http://127.0.0.1:${address.port}`, apiKey: key.secret });
  assert.equal((await client.listDomains()).data.every((item) => item.verified), true);
  const apiDomain = await client.createDomain('api.test');
  txt.set(apiDomain.verificationRecord.name, apiDomain.verificationRecord.value);
  assert.equal((await client.verifyDomain('api.test')).verified, true);
  assert.ok((await client.listDomains()).data.some((item) => item.domain === 'api.test' && item.verified));
  const dashboard = await fetch(`http://127.0.0.1:${address.port}/dashboard`);
  assert.equal(dashboard.status, 200);
  assert.match(dashboard.headers.get('content-security-policy'), /default-src 'none'/);
  assert.match(await dashboard.text(), /API key del proyecto/);
  const dashboardScript = await fetch(`http://127.0.0.1:${address.port}/dashboard.js`);
  const scriptText = await dashboardScript.text();
  assert.match(scriptText, /textContent/);
  assert.doesNotMatch(scriptText, /localStorage|sessionStorage/);
  const mailbox = await client.createMailbox('reader@local.test');
  assert.equal(mailbox.address, 'reader@local.test');
  assert.equal((await client.listMailboxes()).data[0].id, mailbox.id);
  const sent = await client.send({ from: 'sender@example.test', to: ['reader@example.test'], subject: 'API', text: 'works' }, { idempotencyKey: 'http-1' });
  assert.equal(sent.status, 'queued');
  assert.deepEqual((await client.queueStats()).data, { queued: 1 });
  assert.deepEqual(mail.processNext(), { id: sent.id, status: 'captured_local' });
  const listed = await client.listMessages();
  assert.equal(listed.data.length, 1);
  assert.equal((await client.listMailboxes()).data[0].id, mailbox.id);
  assert.equal(listed.data[0].id, sent.id);
  assert.ok((await client.listEvents()).data.some((event) => event.type === 'message.captured_local' && event.payload.data.messageId === sent.id));
  const draft = await client.saveDraft({ from: 'sender@example.test', to: ['reader@example.test'], subject: 'Draft API', text: 'saved' });
  assert.equal(draft.subject, 'Draft API');
  await client.saveTemplate({ name: 'api-template', subject: 'Hello {{name}}', text: 'Hi {{name}}', html: '<b>{{name}}</b>' });
  assert.equal((await client.renderTemplate('api-template', { name: '<Ada>' })).html, '<b>&lt;Ada&gt;</b>');
  assert.equal((await client.listDrafts()).data.length, 1);
  const sentDraft = await client.sendDraft(draft.id, { idempotencyKey: 'api-draft-1' });
  assert.equal(sentDraft.status, 'queued');
  mail.processNext();
  assert.equal((await client.listDrafts()).data.length, 0);
  const alias = await client.createMailboxAlias(mailbox.id, 'api-alias@local.test');
  assert.equal(alias.address, 'api-alias@local.test');
  assert.deepEqual((await client.listThreads(mailbox.id)).data, []);
  const otherTenant = mail.createTenant({ name: 'other' });
  const otherProject = mail.createProject({ tenantId: otherTenant.id, name: 'other' });
  const otherKey = mail.createApiKey({ tenantId: otherTenant.id, projectId: otherProject.id, name: 'other-key' });
  assert.throws(() => mail.createMailbox({ address: 'reader@local.test', apiKey: otherKey.secret }), { statusCode: 403 });
  await verifyDomain(mail, otherKey, 'other.local.test', txt);
  const otherMailbox = mail.createMailbox({ address: 'other@other.local.test', apiKey: otherKey.secret });
  assert.notEqual(otherMailbox.tenantId, tenant.id);
  assert.deepEqual((await client.listMailboxes()).data.map((item) => item.id), [mailbox.id]);
  await assert.rejects(client.listMailboxMessages(otherMailbox.id), { status: 404 });
  assert.throws(() => new PostryClient({ baseUrl: 'http://example.com', apiKey: key.secret }), /loopback/);
});

test('expired queue lease is reclaimed and stale worker cannot complete it', async (t) => {
  const { mail, key } = await fixture(t);
  const message = mail.send(payload(key.secret));
  const firstLease = mail.claimJob({ workerId: 'worker-a', leaseMs: 30_000 });
  assert.equal(firstLease.messageId, message.id);
  mail.db.prepare('UPDATE jobs SET lease_expires_at=? WHERE id=?').run(new Date(Date.now() - 1000).toISOString(), firstLease.id);
  const recovered = mail.claimJob({ workerId: 'worker-b', leaseMs: 30_000 });
  assert.equal(recovered.messageId, message.id);
  assert.equal(recovered.attempts, 2);
  assert.equal(mail.completeJob({ jobId: firstLease.id, workerId: 'worker-a' }), false);
  assert.equal(mail.completeJob({ jobId: recovered.id, workerId: 'worker-b' }), true);
  assert.equal(mail.db.prepare('SELECT count(*) AS count FROM local_captures WHERE message_id=?').get(message.id).count, 1);
});

test('background worker drains the persistent queue', async (t) => {
  const { mail, key } = await fixture(t);
  const queued = mail.send(payload(key.secret));
  const worker = mail.startWorker({ workerId: 'background-worker', pollIntervalMs: 10 });
  t.after(() => worker.close());
  assert.equal(mail.listMessages({ apiKey: key.secret })[0].id, queued.id);
  assert.equal(mail.listMessages({ apiKey: key.secret })[0].status, 'captured_local');
});

test('queue backpressure and bounded retry exhaustion are visible', async (t) => {
  const { mail, key } = await fixture(t, { queue: { maxPendingJobs: 1 } });
  const message = mail.send(payload(key.secret));
  assert.throws(() => mail.send(payload(key.secret, { subject: 'Second' })), { statusCode: 503 });
  let job = mail.claimJob({ workerId: 'retry-worker' });
  assert.equal(mail.failJob({ jobId: job.id, workerId: 'retry-worker', retryDelayMs: 0, maxAttempts: 2 }), true);
  job = mail.claimJob({ workerId: 'retry-worker' });
  assert.equal(job.attempts, 2);
  assert.equal(mail.failJob({ jobId: job.id, workerId: 'retry-worker', retryDelayMs: 0, maxAttempts: 2 }), true);
  assert.equal(mail.listMessages({ apiKey: key.secret })[0].status, 'failed');
  assert.equal(mail.db.prepare('SELECT status,last_error_code FROM jobs WHERE message_id=?').get(message.id).status, 'failed');
});

test('loopback SMTP receiver rejects relay and durably stores accepted MIME before 250', async (t) => {
  const { mail, key, tenant, project } = await fixture(t);
  const mailbox = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'inbox@local.test', apiKey: key.secret });
  mail.createAlias({ apiKey: key.secret, mailboxId: mailbox.id, address: 'alias@local.test' });
  const smtp = await mail.listenSmtp({ port: 0, maxMessageBytes: 32 * 1024 });
  t.after(() => smtp.close());
  const accepted = await sendSmtp({ host: '127.0.0.1', port: smtp.port, secure: 'starttls', timeoutMs: 3000,
    sender: 'sender@example.test', recipients: [mailbox.address], message: 'From: sender@example.test\r\nTo: inbox@local.test\r\nMessage-ID: <fixture-root@local.test>\r\nSubject: SMTP fixture\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nstored durably\r\n' });
  assert.deepEqual(accepted.accepted, [mailbox.address]);
  const stored = mail.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id });
  assert.equal(stored.length, 1);
  assert.equal(stored[0].subject, 'SMTP fixture');
  assert.equal(stored[0].text.trim(), 'stored durably');
  assert.ok(mail.db.prepare('SELECT raw_mime FROM inbound_messages WHERE id=?').get(stored[0].id).raw_mime.length > 0);
  await assert.rejects(sendSmtp({ host: '127.0.0.1', port: smtp.port, sender: 'sender@example.test', recipients: ['relay@outside.test'], message: 'Subject: no relay\r\n\r\ndeny\r\n' }), { code: 'SMTP_RECIPIENT_REJECTED' });
  await assert.rejects(sendSmtp({ host: '127.0.0.1', port: smtp.port, sender: 'sender@example.test', recipients: [mailbox.address], message: `Subject: too large\r\n\r\n${'x'.repeat(40 * 1024)}\r\n` }));
  assert.equal(mail.listMailboxMessages({ apiKey: key.secret, mailboxId: mailbox.id }).length, 1);
  const aliased = await sendSmtp({ host: '127.0.0.1', port: smtp.port, sender: 'sender@example.test', recipients: ['alias@local.test'],
    message: 'Message-ID: <fixture-thread-1@local.test>\r\nSubject: Re: SMTP fixture\r\nIn-Reply-To: <fixture-root@local.test>\r\nReferences: <fixture-root@local.test>\r\n\r\nalias delivery\r\n' });
  assert.deepEqual(aliased.accepted, ['alias@local.test']);
  const threads = mail.listThreads({ apiKey: key.secret, mailboxId: mailbox.id });
  assert.equal(threads.length, 1);
  assert.equal(threads[0].messages.length, 2);
  assert.ok(threads[0].messages.some((message) => message.messageId === '<fixture-thread-1@local.test>'));
});

test('independent Postry instances deliver through STARTTLS and persist acceptance', async (t) => {
  const openssl = spawnSync('openssl', ['version'], { stdio: 'ignore' });
  if (openssl.error || openssl.status !== 0) {
    t.skip('OpenSSL is required to create the ephemeral STARTTLS certificate');
    return;
  }
  const tlsDir = await mkdtemp(join(tmpdir(), 'postry-tls-'));
  t.after(() => rm(tlsDir, { recursive: true, force: true }));
  const keyPath = join(tlsDir, 'key.pem');
  const certPath = join(tlsDir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', keyPath, '-out', certPath,
    '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
  const keyPem = await readFile(keyPath);
  const certPem = await readFile(certPath);
  const dkimKey = generateKeyPairSync('rsa', { modulusLength: 2048,
    publicKeyEncoding: { format: 'der', type: 'spki' }, privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
  const dkimSigner = createDkimSigner({ domain: 'local.test', selector: 'postry-test', privateKey: dkimKey.privateKey });
  const resolver = {
    resolveTxt: async (name) => {
      if (name === 'local.test') return [['v=spf1 ip4:127.0.0.1 -all']];
      if (name === '_dmarc.local.test') return [['v=DMARC1; p=reject; adkim=s; aspf=s']];
      if (name === '_dmarc.spoof.test') return [['v=DMARC1; p=reject; adkim=s; aspf=s']];
      if (name === 'postry-test._domainkey.local.test') return [[`v=DKIM1; k=rsa; p=${dkimKey.publicKey.toString('base64')}`]];
      const error = new Error('record not found'); error.code = 'ENODATA'; throw error;
    },
    resolve4: async () => [], resolve6: async () => [], resolveMx: async () => [],
  };

  const receiverFixture = await fixture(t);
  const receiverMailbox = receiverFixture.mail.createMailbox({ tenantId: receiverFixture.tenant.id, projectId: receiverFixture.project.id,
    address: 'receiver@local.test', apiKey: receiverFixture.key.secret });
  const listener = await receiverFixture.mail.listenSmtp({ port: 0, key: keyPem, cert: certPem, requireTls: true,
    domainAuth: { verifySpf: true, verifyDmarc: true, resolver } });
  t.after(() => listener.close());

  const senderDir = await mkdtemp(join(tmpdir(), 'postry-sender-'));
  t.after(() => rm(senderDir, { recursive: true, force: true }));
  const verificationTxt = new Map();
  const domainResolver = { resolveTxt: async (name) => {
    if (verificationTxt.has(name)) return [[verificationTxt.get(name)]];
    return resolver.resolveTxt(name);
  } };
  const smtpTransport = {
    direct: true, allowPrivateMx: true, mxResolver: async () => [{ exchange: '127.0.0.1', priority: 10 }], port: listener.port,
    secure: 'required-starttls', servername: 'localhost', ca: certPem, retryDelayMs: 0, dkim: dkimSigner,
  };
  let sender = await Postry.create({ dataDir: senderDir, smtpTransport, domainResolver });
  t.after(() => sender.close());
  const tenant = sender.createTenant({ name: 'sender-tenant' });
  const project = sender.createProject({ tenantId: tenant.id, name: 'outbound' });
  const senderMailboxKey = sender.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'mailbox-key' });
  await verifyDomain(sender, senderMailboxKey, 'local.test', verificationTxt);
  await verifyDomain(sender, senderMailboxKey, 'spoof.test', verificationTxt);
  const senderMailbox = sender.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'sender@local.test', apiKey: senderMailboxKey.secret });
  const eventRequests = [];
  let failWebhookOnce = true;
  const eventSink = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    eventRequests.push({ headers: request.headers, body: Buffer.concat(chunks).toString('utf8') });
    response.writeHead(failWebhookOnce ? 503 : 204).end();
    failWebhookOnce = false;
  });
  await new Promise((resolveListen) => eventSink.listen(0, '127.0.0.1', resolveListen));
  t.after(() => new Promise((resolveClose) => eventSink.close(resolveClose)));
  sender.webhook = { url: `http://127.0.0.1:${eventSink.address().port}/events`, secret: 'local-webhook-test-secret', tenantId: tenant.id, projectId: project.id };
  const apiKey = sender.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'sender' });
  const queued = sender.send(payload(apiKey.secret, { from: 'sender@local.test', to: [receiverMailbox.address], subject: 'STARTTLS delivery', text: 'persisted by the receiver' }));
  const testRaw = createMimeMessage({ from: 'sender@local.test', to: [receiverMailbox.address], subject: 'DKIM probe', text: 'probe' }, { dkim: dkimSigner });
  assert.equal((await verifyDkim(testRaw, { resolveTxt: resolver.resolveTxt })).status, 'pass');
  const tamperedRaw = testRaw.replace('cHJvYmU=', 'cHJvYmA=');
  assert.equal((await verifyDkim(tamperedRaw, { resolveTxt: resolver.resolveTxt })).reason, 'body_hash_mismatch');

  const result = await sender.deliverNext({ workerId: 'smtp-worker' });
  assert.equal(result.id, queued.id);
  assert.equal(result.status, 'accepted_by_smtp');
  assert.equal(sender.listMessages({ apiKey: apiKey.secret })[0].status, 'accepted_by_smtp');
  assert.equal(sender.db.prepare('SELECT count(*) AS count FROM local_captures').get().count, 0);
  const received = receiverFixture.mail.listMailboxMessages({ apiKey: receiverFixture.key.secret, mailboxId: receiverMailbox.id });
  assert.equal(received.length, 1);
  assert.equal(received[0].subject, 'STARTTLS delivery');
  assert.equal(received[0].text.trim(), 'persisted by the receiver');
  assert.equal(received[0].authResults.spf.result, 'pass');
  assert.equal(received[0].authResults.dkim[0].status, 'pass', JSON.stringify(received[0].authResults.dkim[0]));
  assert.equal(received[0].authResults.dmarc.result, 'pass');
  assert.equal(await sender.dispatchEvents(), 1);
  assert.equal(await sender.dispatchEvents({ nowMs: Date.now() + 10_000 }), 1);
  assert.equal(eventRequests.length, 3);
  for (const request of eventRequests) {
    assert.ok(Math.abs(Date.now() / 1000 - Number(request.headers['x-postry-timestamp'])) < 60);
    const signature = createHmac('sha256', sender.webhook.secret).update(`${request.headers['x-postry-timestamp']}.${request.body}`).digest('hex');
    assert.equal(request.headers['x-postry-signature'], `sha256=${signature}`);
  }
  assert.ok(sender.listEvents({ apiKey: apiKey.secret }).every((event) => event.status === 'sent'));

  const reference = Object.values(receiverFixture.mail.db.prepare('SELECT * FROM inbound_messages').get()).map(String).join('\n')
    .match(/<([a-f0-9-]{36}\.[a-f0-9]{32})@postry\.local>/)[1];
  const bounceListener = await sender.listenSmtp({ port: 0 });
  t.after(() => bounceListener.close());
  const dsn = [
    'From: Mail Delivery Subsystem <mailer-daemon@local.test>',
    `To: ${senderMailbox.address}`,
    'Subject: Delivery Status Notification (Failure)',
    'MIME-Version: 1.0',
    'Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-boundary"',
    '',
    '--dsn-boundary',
    'Content-Type: text/plain; charset=utf-8',
    '',
    'Delivery failed.',
    '--dsn-boundary',
    'Content-Type: message/delivery-status',
    '',
    'Reporting-MTA: dns; mx.local.test',
    `Original-Envelope-Id: ${reference}`,
    `Final-Recipient: rfc822; ${receiverMailbox.address}`,
    'Action: failed',
    'Status: 5.1.1',
    'Diagnostic-Code: smtp; 550 mailbox unavailable',
    '--dsn-boundary--',
    '',
  ].join('\r\n');
  await sendSmtp({ host: '127.0.0.1', port: bounceListener.port, sender: '', recipients: [senderMailbox.address], message: dsn });
  await sendSmtp({ host: '127.0.0.1', port: bounceListener.port, sender: '', recipients: [senderMailbox.address], message: dsn });
  assert.equal(sender.listMessages({ apiKey: apiKey.secret }).find((item) => item.id === queued.id).status, 'bounced');
  assert.equal(sender.listEvents({ apiKey: apiKey.secret }).filter((event) => event.type === 'delivery.bounced' && event.payload.data.messageId === queued.id).length, 1);

  const otherTenant = sender.createTenant({ name: 'isolated-tenant' });
  const otherProject = sender.createProject({ tenantId: otherTenant.id, name: 'isolated-project' });
  const otherKey = sender.createApiKey({ tenantId: otherTenant.id, projectId: otherProject.id, name: 'isolated-key' });
  await verifyDomain(sender, otherKey, 'isolated.sender.test', verificationTxt);
  sender.send(payload(otherKey.secret, { from: 'isolated@isolated.sender.test', subject: 'Isolated event' }));
  sender.processNext();
  assert.equal(sender.listEvents({ apiKey: apiKey.secret }).some((event) => event.payload.data.status === 'captured_local' && event.payload.data.messageId !== queued.id), false);
  assert.equal(sender.listEvents({ apiKey: otherKey.secret }).length, 1);
  assert.equal(await sender.dispatchEvents(), 3);
  assert.equal(sender.listEvents({ apiKey: otherKey.secret })[0].status, 'queued');

  // The 5.1.1 report above suppressed the address; an operator lifts it before writing to it again.
  assert.deepEqual(sender.listSuppressions({ apiKey: apiKey.secret }).map((entry) => entry.address), [receiverMailbox.address]);
  sender.removeSuppression({ apiKey: apiKey.secret, address: receiverMailbox.address });

  const spoofed = sender.send(payload(apiKey.secret, { from: 'attacker@spoof.test', to: [receiverMailbox.address], subject: 'DMARC reject', text: 'must be rejected' }));
  const bounced = await sender.deliverNext({ workerId: 'smtp-worker' });
  assert.equal(bounced.id, spoofed.id);
  assert.equal(bounced.status, 'bounced');
  assert.equal(sender.db.prepare("SELECT status FROM delivery_recipients WHERE message_id=?").get(spoofed.id).status, 'bounced');
  assert.equal(receiverFixture.mail.listMailboxMessages({ apiKey: receiverFixture.key.secret, mailboxId: receiverMailbox.id }).length, 1);

  await listener.close();
  const retry = sender.send(payload(apiKey.secret, { from: 'sender@local.test', to: [receiverMailbox.address], subject: 'Retry after interruption', text: 'retry persisted' }));
  const interrupted = await sender.deliverNext({ workerId: 'smtp-worker' });
  assert.equal(interrupted.status, 'queued');
  assert.equal(sender.db.prepare('SELECT status FROM jobs WHERE message_id=?').get(retry.id).status, 'queued');
  await receiverFixture.mail.close();
  receiverFixture.mail = await Postry.create({ dataDir: receiverFixture.dataDir });
  t.after(() => receiverFixture.mail.close());
  const restartedListener = await receiverFixture.mail.listenSmtp({ port: listener.port, key: keyPem, cert: certPem, requireTls: true,
    domainAuth: { verifySpf: true, verifyDmarc: true, resolver } });
  t.after(() => restartedListener.close());
  await sender.close();
  sender = await Postry.create({ dataDir: senderDir, smtpTransport, domainResolver });
  sender.webhook = { url: `http://127.0.0.1:${eventSink.address().port}/events`, secret: 'local-webhook-test-secret', tenantId: tenant.id, projectId: project.id };
  t.after(() => sender.close());
  const recovered = await sender.deliverNext({ workerId: 'smtp-worker' });
  assert.equal(recovered.status, 'accepted_by_smtp');
  assert.equal(sender.db.prepare('SELECT attempts FROM delivery_recipients WHERE message_id=?').get(retry.id).attempts, 2);
});

test('inbound delivery stays isolated across domains and tenants', async (t) => {
  const receiverFixture = await fixture(t);
  await verifyDomain(receiverFixture.mail, receiverFixture.key, 'alpha.test', receiverFixture.txt);
  const firstMailbox = receiverFixture.mail.createMailbox({ tenantId: receiverFixture.tenant.id, projectId: receiverFixture.project.id,
    address: 'first@alpha.test', apiKey: receiverFixture.key.secret });
  const secondTenant = receiverFixture.mail.createTenant({ name: 'second-tenant' });
  const secondProject = receiverFixture.mail.createProject({ tenantId: secondTenant.id, name: 'second-project' });
  const secondKey = receiverFixture.mail.createApiKey({ tenantId: secondTenant.id, projectId: secondProject.id, name: 'second-key' });
  await verifyDomain(receiverFixture.mail, secondKey, 'beta.test', receiverFixture.txt);
  const secondMailbox = receiverFixture.mail.createMailbox({ tenantId: secondTenant.id, projectId: secondProject.id,
    address: 'second@beta.test', apiKey: secondKey.secret });
  const inbound = await receiverFixture.mail.listenSmtp({ port: 0 });
  t.after(() => inbound.close());

  const senderDir = await mkdtemp(join(tmpdir(), 'postry-domain-sender-'));
  t.after(() => rm(senderDir, { recursive: true, force: true }));
  const senderTxt = new Map();
  const sender = await Postry.create({ dataDir: senderDir,
    domainResolver: { resolveTxt: async (name) => senderTxt.has(name) ? [[senderTxt.get(name)]] : [] },
    smtpTransport: { host: '127.0.0.1', port: inbound.port, secure: 'starttls' } });
  t.after(() => sender.close());
  const tenant = sender.createTenant({ name: 'source' });
  const project = sender.createProject({ tenantId: tenant.id, name: 'source-project' });
  const key = sender.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'source-key' });
  await verifyDomain(sender, key, 'example.test', senderTxt);
  const message = sender.send(payload(key.secret, { to: [firstMailbox.address, secondMailbox.address], subject: 'Tenant routing', text: 'separate rows' }));
  const delivered = await sender.deliverNext();
  assert.equal(delivered.status, 'accepted_by_smtp');
  assert.equal(receiverFixture.mail.listMailboxMessages({ apiKey: receiverFixture.key.secret, mailboxId: firstMailbox.id }).length, 1);
  assert.equal(receiverFixture.mail.listMailboxMessages({ apiKey: secondKey.secret, mailboxId: secondMailbox.id }).length, 1);
  assert.throws(() => receiverFixture.mail.listMailboxMessages({ apiKey: receiverFixture.key.secret, mailboxId: secondMailbox.id }), { statusCode: 404 });
  assert.equal(sender.listMessages({ apiKey: key.secret })[0].id, message.id);
});

test('public SMTP requires explicit opt-in, TLS material and domain authentication', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-public-guard-'));
  t.after(() => rm(dataDir, { recursive: true, force: true }));
  const mail = await Postry.create({ dataDir, allowPublicSmtp: true });
  t.after(() => mail.close());
  assert.throws(() => mail.listenSmtp({ host: '0.0.0.0' }), /TLS and SPF\/DMARC/);
});
