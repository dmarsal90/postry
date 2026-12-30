// Phase F, delivery 4: encrypted backups and project export. Loopback only.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Postry } from '../../../src/index.js';
import { both } from '../../v5/tests/helpers.mjs';
import { deliver, fixture, message } from '../../v2/tests/helpers.mjs';
import { LocalBlobStore } from '../../../src/attachments.js';
import { discard } from '../../../test/scratch.js';

const workspace = (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'pexp-'));
  discard(dir);
  return dir;
};
const attachments = [{ filename: 'secret.txt', contentType: 'text/plain', content: Buffer.from('attachment-marker') }];

test('an encrypted backup restores whole, and nothing readable or partial is left behind', async (t) => {
  const { mail, key } = await fixture(t);
  const dir = workspace(t);
  // More than one read chunk, so the streaming boundaries are exercised.
  const big = Buffer.concat([Buffer.from('attachment-marker'), randomBytes(3 * 1024 * 1024)]);
  const sent = await mail.send(message(key.secret, { text: 'body-marker', attachments: [{ ...attachments[0], content: big }] }));
  const encryptionKey = randomBytes(32);
  const file = join(dir, 'snapshot.bak');
  const snapshot = await mail.backup({ destination: file, encryptionKey });
  assert.deepEqual(readdirSync(dir), ['snapshot.bak']);
  const bytes = readFileSync(file);
  if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
  for (const marker of ['body-marker', 'attachment-marker', 'SQLite format', 'x@a.test']) assert.equal(bytes.includes(marker), false, marker);

  const restored = await Postry.restore({ backupPath: file, dataDir: join(dir, 'restored'), sha256: snapshot.sha256, encryptionKey });
  t.after(() => restored.close());
  assert.equal((await restored.getMessage({ apiKey: key.secret, id: sent.id })).text, 'body-marker');
  assert.deepEqual(Buffer.from((await restored.getAttachment({ apiKey: key.secret, id: sent.id, index: 0 })).content), big);

  const refused = async (input, expected) => {
    await assert.rejects(Postry.restore({ dataDir: join(dir, 'refused'), ...input }), expected);
    assert.equal(existsSync(join(dir, 'refused')), false);
    assert.deepEqual(readdirSync(dir).filter((name) => name.startsWith('.')), []);
  };
  await refused({ backupPath: file, encryptionKey: randomBytes(32) }, /wrong key or altered/);
  await refused({ backupPath: file }, /is encrypted/);
  await refused({ backupPath: file, encryptionKey: Buffer.alloc(16) }, /32-byte/);
  const flipped = (at) => { const copy = Buffer.from(bytes); copy[at] ^= 1; const path = join(dir, 'altered.bak'); writeFileSync(path, copy); return path; };
  // Salt, nonce, first entry, the middle of the attachment and the tag.
  for (const at of [9, 25, 36, bytes.length >> 1, bytes.length - 1]) await refused({ backupPath: flipped(at), encryptionKey }, /wrong key or altered/);
  writeFileSync(join(dir, 'altered.bak'), bytes.subarray(0, bytes.length - 100));
  await refused({ backupPath: join(dir, 'altered.bak'), encryptionKey }, /wrong key or altered/);
  await mail.backup({ destination: join(dir, 'plain.sqlite') });
  await refused({ backupPath: join(dir, 'plain.sqlite'), encryptionKey }, /not encrypted/);
});

both(test, 'an export holds one project, with attachments and without secrets', async (t, start, backend) => {
  const dir = workspace(t);
  const files = workspace(t);
  const env = await start({ encryption: { activeKey: 'k', keys: { k: randomBytes(32) } },
    ...(backend === 'postgres' ? { attachmentStore: new LocalBlobStore(files) } : {}) });
  const { store, key: apiKey } = env;
  const owner = async (key) => (await env.query(
    `SELECT tenant_id AS "tenantId",project_id AS "projectId" FROM ${store.pool ? 'postry_messages' : 'messages'} WHERE id=${store.pool ? '$1' : '?'}`,
    (await store.send({ apiKey: key, from: 'a@a.test', to: ['to@a.test'], subject: 's', text: 'body-marker', cc: ['cc@a.test'], attachments })).id))[0];
  const scope = await owner(apiKey);
  await store.createMailbox({ apiKey, address: 'in@a.test' });
  const smtp = await store.listenSmtp();
  assert.match(await deliver(smtp.port, { from: 'out@else.test', to: ['in@a.test'], data: 'From: out@else.test\r\nTo: in@a.test\r\nSubject: hello\r\n\r\ninbound-marker' }), /^250/);
  const file = join(dir, 'project.ndjson');
  const report = await store.exportProject({ ...scope, destination: file });
  assert.deepEqual([report.messages, report.inbound, report.unavailableAttachments], [1, 1, 0]);
  assert.ok(report.events >= 1);
  const content = readFileSync(file, 'utf8');
  if (process.platform !== 'win32') assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir), ['project.ndjson']);
  assert.equal(content.includes(apiKey), false);
  const records = content.trim().split('\n').map((line) => JSON.parse(line));
  const [sent] = records.filter((record) => record.type === 'message');
  assert.deepEqual([sent.text, sent.cc, Buffer.from(sent.attachments[0].content, 'base64').toString()], ['body-marker', ['cc@a.test'], 'attachment-marker']);
  const [received] = records.filter((record) => record.type === 'inbound');
  assert.equal(received.mailbox, 'in@a.test');
  assert.match(Buffer.from(received.raw, 'base64').toString(), /inbound-marker/);
  assert.ok(records.every((record) => record.type !== 'event' || record.eventType));

  // A forwarding confirmation code is withheld from the API, so the export does not carry it either.
  await env.query(`UPDATE ${store.pool ? 'postry_messages' : 'messages'} SET idempotency_key='fwdconfirm:x'`);
  await store.exportProject({ ...scope, destination: join(dir, 'again.ndjson') });
  assert.equal(readFileSync(join(dir, 'again.ndjson'), 'utf8').includes('body-marker'), false);
  rmSync(join(dir, 'again.ndjson'));

  await assert.rejects(store.exportProject({ ...scope, destination: file }), { code: 'EEXIST' });
  await assert.rejects(store.exportProject({ tenantId: scope.tenantId, projectId: 'nope', destination: join(dir, 'none') }), /project not found/);
  assert.deepEqual(readdirSync(dir), ['project.ndjson']);
});

test('the command line takes the backup key from a file and exports a project', async (t) => {
  const dir = workspace(t);
  const data = join(dir, 'data');
  const bin = fileURLToPath(new URL('../../../bin/postry.js', import.meta.url));
  const run = (args) => new Promise((resolve) => execFile(process.execPath, [bin, ...args], (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })));
  const ok = async (args) => { const result = await run(args); assert.equal(result.code, 0, result.stderr); return result.stdout; };
  const { project } = JSON.parse(await ok(['init', '--data-dir', data, '--key-file', join(dir, 'api.key')]));
  const secret = randomBytes(32).toString('base64');
  writeFileSync(join(dir, 'backup.key'), `${secret}\n`);
  const encrypted = ['--encryption-key-file', join(dir, 'backup.key')];
  await ok(['backup', '--data-dir', data, '--out', join(dir, 'b.bak'), ...encrypted]);
  await ok(['restore', '--from', join(dir, 'b.bak'), '--data-dir', join(dir, 'other'), ...encrypted]);
  assert.equal(JSON.parse(await ok(['export', '--data-dir', join(dir, 'other'), '--project', project.id, '--out', join(dir, 'p.ndjson')])).messages, 0);
  writeFileSync(join(dir, 'short.key'), 'not-a-key-but-maybe-a-password');
  const refused = await run(['backup', '--data-dir', data, '--out', join(dir, 'c.bak'), '--encryption-key-file', join(dir, 'short.key')]);
  assert.match(refused.stderr, /32 random bytes/);
  assert.doesNotMatch(refused.stderr + refused.stdout, /password/);
  assert.equal(existsSync(join(dir, 'c.bak')), false);
});

test('a send made while a project is exported is not caught in the export transaction', async (t) => {
  const { mail, key, tenant, project } = await fixture(t);
  for (let index = 0; index < 5; index += 1) await mail.send(message(key.secret));
  const exporting = mail.exportProject({ tenantId: tenant.id, projectId: project.id, destination: join(workspace(t), 'p.ndjson') });
  await Promise.resolve();
  await mail.send(message(key.secret));
  await exporting;
});
