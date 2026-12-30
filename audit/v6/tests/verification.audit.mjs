// V6 verification of the V5 candidate: probes aimed where a V5 fix could fall short. Loopback only.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SMTPServer } from 'smtp-server';
import { PostryClient } from '../../../src/client.js';
import { sendSmtp } from '../../../src/smtp-transport.js';
import { both } from '../../v5/tests/helpers.mjs';
import { discard } from '../../../test/scratch.js';

const draft = (store, apiKey, text) => store.saveDraft({ apiKey, from: 'x@a.test', subject: 's', text });
const table = (backend) => (backend === 'postgres' ? 'postry_drafts' : 'drafts');
const key32 = Buffer.alloc(32, 7);
// Leaves the database as an earlier release recorded it, so that reopening runs the upgrade.
const asEarlierRelease = async (backend, query) => {
  if (backend === 'sqlite') return query('DELETE FROM schema_migrations WHERE version=12');
  await query('DELETE FROM postry_schema_migrations');
  return query('INSERT INTO postry_schema_migrations(version) VALUES(7)');
};

// V5-002 protects new writes. A database written by V4 may already hold the look-alike bytes unmarked.
for (const prefix of ['pe1', 'pe2']) {
  both(test, `a ${prefix} look-alike stored by an earlier version does not break reads after upgrade`, async (t, start, backend) => {
    const { store, key, query, reopen } = await start();
    const saved = await draft(store, key, 'placeholder');
    // Both a crude imitation and one with the exact shape of a sealed value.
    for (const value of [`\u0001${prefix}:not-sealed`, `\u0001${prefix}:k:${'A'.repeat(60)}`]) {
      await query(`UPDATE ${table(backend)} SET text_body='${value}' WHERE id='${saved.id}'`);
      await asEarlierRelease(backend, query);
      const upgraded = await reopen({});
      assert.equal((await upgraded.getDraft({ apiKey: key, id: saved.id })).text, value);
    }
  });
}

both(test, 'the upgrade leaves genuinely sealed rows untouched', async (t, start, backend) => {
  const encryption = { activeKey: 'k', keys: { k: key32 } };
  const { store, key, query, reopen } = await start({ encryption });
  const saved = await draft(store, key, 'secret');
  await asEarlierRelease(backend, query);
  const upgraded = await reopen({ encryption });
  assert.equal((await upgraded.getDraft({ apiKey: key, id: saved.id })).text, 'secret');
});

both(test, 'one unmarked look-alike does not stop an operator from turning encryption on', async (t, start, backend) => {
  const { store, key, query, reopen } = await start();
  const saved = await draft(store, key, 'placeholder');
  await query(`UPDATE ${table(backend)} SET text_body='\u0001pe2:not-sealed' WHERE id='${saved.id}'`);
  await asEarlierRelease(backend, query);
  const sealed = await reopen({ encryption: { activeKey: 'k', keys: { k: key32 } } });
  await assert.doesNotReject(async () => sealed.reencrypt());
});

both(test, 'text that begins with the literal marker round-trips, before and after encryption is enabled', async (t, start) => {
  const { store, key, reopen } = await start();
  const text = '\u0001p00:kept as written';
  const saved = await draft(store, key, text);
  assert.equal((await store.getDraft({ apiKey: key, id: saved.id })).text, text);
  const sealed = await reopen({ encryption: { activeKey: 'k', keys: { k: key32 } } });
  await sealed.reencrypt();
  assert.equal((await sealed.getDraft({ apiKey: key, id: saved.id })).text, text);
});

both(test, 'the SDK pages through HTTP with before and beforeId without skipping ties', async (t, start, backend) => {
  const { store, key, query } = await start();
  for (const text of ['1', '2', '3']) await draft(store, key, text);
  await query(`UPDATE ${table(backend)} SET updated_at='2026-01-01T00:00:00.000Z'`);
  const server = await (backend === 'postgres' ? store.listenApi() : store.listen());
  t.after(() => server.close());
  const client = new PostryClient({ baseUrl: `http://127.0.0.1:${server.port}`, apiKey: key });
  const seen = [];
  let cursor = {};
  for (let page = 0; page < 5; page += 1) {
    const { data } = await client.listDrafts({ limit: 1, ...cursor });
    if (!data.length) break;
    seen.push(data[0].id);
    cursor = { before: data[0].updatedAt, beforeId: data[0].id };
  }
  assert.equal(new Set(seen).size, 3);
});

test('an authenticated relay accepts mail over STARTTLS and rejects a wrong password', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'postry-relay-'));
  discard(dir);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost'], { stdio: 'ignore' });
  const cert = readFileSync(join(dir, 'c'));
  const received = [];
  const relay = new SMTPServer({
    key: readFileSync(join(dir, 'k')), cert, authMethods: ['PLAIN'], logger: false,
    onAuth: (auth, session, done) => done(auth.password === 'right' ? null : new Error('bad credentials'), { user: auth.username }),
    onData(stream, session, done) { stream.resume(); stream.on('end', () => { received.push({ user: session.user, secure: session.secure }); done(); }); },
  });
  await new Promise((resolve) => relay.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => relay.close(resolve)));
  const mail = { host: '127.0.0.1', port: relay.server.address().port, servername: 'localhost', ca: cert, secure: 'required-starttls',
    sender: 'x@a.test', recipients: ['r@b.test'], message: 'Subject: s\r\n\r\nbody\r\n' };
  await sendSmtp({ ...mail, auth: { username: 'u', password: 'right' } });
  assert.deepEqual(received, [{ user: 'u', secure: true }]);
  await assert.rejects(sendSmtp({ ...mail, auth: { username: 'u', password: 'wrong' } }));
  assert.equal(received.length, 1);
});
