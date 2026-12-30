// Phase E, delivery 7: MTA-STS (RFC 8461) on direct MX delivery.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { enforcedMx, fetchPolicy, mxAllowed, parsePolicy, recordId } from '../../../src/mta-sts.js';
import { sendDirectSmtp } from '../../../src/smtp-transport.js';
import { both } from '../../v5/tests/helpers.mjs';
import { message, sink } from '../../v2/tests/helpers.mjs';
import { discard } from '../../../test/scratch.js';

const policy = (mode = 'enforce', mx = 'mx.good.test') => `version: STSv1\r\nmode: ${mode}\r\nmx: ${mx}\r\nmax_age: 86400\r\n`;
const memory = () => { const rows = new Map(); return { rows, load: (d) => rows.get(d) ?? null, save: (d, p) => rows.set(d, p) }; };

test('records and policies are read strictly', () => {
  assert.equal(recordId([['v=STSv1; ', 'id=20260101;']]), '20260101');
  assert.equal(recordId([['v=spf1 -all'], ['v=STSv1; id=a;']]), 'a');
  for (const bad of [[], [['v=STSv1; id=a;'], ['v=STSv1; id=b;']], [['v=STSv1;']], [['id=a; v=STSv1;']]]) assert.equal(recordId(bad), null);
  assert.deepEqual(parsePolicy(`${policy()}mx: *.Backup.test.\nmode: none\nunknown: x\n`), { mode: 'enforce', mx: ['mx.good.test', '*.backup.test'], maxAge: 86400 });
  for (const bad of ['', policy('strict'), policy().replace('STSv1', 'STSv2'), policy().replace('86400', '99999999'), policy('enforce', 'a b'), 'version: STSv1\nmode: enforce\nmax_age: 1\n']) assert.equal(parsePolicy(bad), null);
  assert.equal(mxAllowed(['*.good.test'], 'MX.good.test.'), true);
  for (const host of ['good.test', 'a.mx.good.test', 'mx.evil.test']) assert.equal(mxAllowed(['*.good.test'], host), false);
});

test('a cached policy outlives failures and a new id replaces it', async () => {
  const cache = memory();
  let id = 'one';
  let body = policy();
  let fetches = 0;
  const options = { resolveTxt: async () => { if (!id) throw new Error('SERVFAIL'); return [[`v=STSv1; id=${id};`]]; },
    fetchPolicy: async () => { fetches += 1; if (!body) throw new Error('down'); return body; } };
  const ask = () => enforcedMx('cache.test', cache, options);
  assert.deepEqual(await ask(), ['mx.good.test']);
  assert.deepEqual(await ask(), ['mx.good.test']);
  assert.equal(fetches, 1);
  id = null; body = '';
  assert.deepEqual(await ask(), ['mx.good.test']);
  id = 'two';
  assert.deepEqual(await ask(), ['mx.good.test']);
  await ask();
  assert.equal(fetches, 2); // a failed fetch is not repeated at once
  id = 'three'; body = policy('testing');
  assert.equal(await ask(), null);
  cache.rows.get('cache.test').fetchedAt = 0;
  id = null;
  assert.equal(await ask(), null);
});

test('the policy is only taken from a certified host, without redirects or oversize bodies', { skip: process.platform === 'win32' && 'Windows does not resolve *.localhost' }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'postry-sts-'));
  discard(dir);
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), '-days', '1',
    '-subj', '/CN=mta-sts.localhost', '-addext', 'subjectAltName=DNS:mta-sts.localhost'], { stdio: 'ignore' });
  const cert = readFileSync(join(dir, 'c'));
  let answer = [200, 'text/plain; charset=utf-8', policy()];
  const server = createServer({ key: readFileSync(join(dir, 'k')), cert }, (_request, response) => {
    response.writeHead(answer[0], { 'content-type': answer[1], location: '/elsewhere' });
    response.end(answer[2]);
  });
  // "localhost" may resolve to either loopback family.
  await new Promise((resolve) => server.listen(0, resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const settings = { port: server.address().port, ca: cert, allowPrivate: true, timeoutMs: 5000 };
  assert.equal(await fetchPolicy('localhost', settings), policy());
  await assert.rejects(fetchPolicy('localhost', { ...settings, allowPrivate: false }), /no public address/);
  await assert.rejects(fetchPolicy('localhost', { ...settings, ca: undefined }), /self.signed|certificate/i);
  for (answer of [[301, 'text/plain', ''], [200, 'text/html', policy()], [200, 'text/plain', 'a'.repeat(70_000)]]) await assert.rejects(fetchPolicy('localhost', settings), /not usable|too large/);
});

test('an enforced policy refuses other exchanges and unencrypted ones, without giving up for good', async (t) => {
  const next = await sink(t);
  const send = (allowed, extra = {}) => sendDirectSmtp({ sender: 'x@a.test', recipient: 'r@remote.test', message: 'Subject: s\r\n\r\nbody', port: next.port,
    allowPrivateMx: true, secure: 'starttls', mxResolver: async () => [{ exchange: 'localhost', priority: 1 }], mxPolicy: async () => allowed, ...extra });
  await assert.rejects(send(() => false), { code: 'SMTP_MTA_STS_MX_MISMATCH', retryable: true });
  // The sink offers no STARTTLS.
  await assert.rejects(send(() => true), { code: 'SMTP_STARTTLS_REQUIRED', retryable: true });
  await assert.rejects(send(() => true, { secure: false }), { code: 'SMTP_STARTTLS_REQUIRED' });
  assert.equal(next.received.length, 0);
  await send(null);
  await send(() => false, { mxHost: 'localhost' });
  assert.equal(next.received.length, 2);
});

both(test, 'delivery stays queued under an enforced policy, across a restart and an upgrade', async (t, start, backend) => {
  const next = await sink(t);
  let online = true;
  const mtaSts = { resolveTxt: async () => { if (!online) throw new Error('offline'); return [['v=STSv1; id=a;']]; }, fetchPolicy: async () => policy('enforce', 'mx.elsewhere.test') };
  // The only exchange is loopback, which the policy does not list.
  const smtpTransport = { direct: true, port: next.port, allowPrivateMx: true, retryDelayMs: 0, mxResolver: async () => [{ exchange: 'localhost', priority: 1 }], mtaSts };
  const { store, key, query, reopen } = await start({ smtpTransport });
  const table = backend === 'postgres' ? 'postry_mta_sts_policies' : 'mta_sts_policies';
  await store.send(message(key));
  assert.equal((await store.deliverNext()).errorCode, 'SMTP_MTA_STS_MX_MISMATCH');
  assert.equal((await query(`SELECT mode FROM ${table}`))[0].mode, 'enforce');
  online = false;
  let restarted = await reopen({ smtpTransport });
  const held = await restarted.deliverNext();
  assert.deepEqual([held.status, held.errorCode], ['queued', 'SMTP_MTA_STS_MX_MISMATCH']);
  assert.equal(next.received.length, 0);
  await query(`DROP TABLE ${table}`);
  await query(backend === 'postgres' ? 'DELETE FROM postry_schema_migrations WHERE version=17' : 'DELETE FROM schema_migrations WHERE version=19');
  restarted = await reopen({ smtpTransport: { ...smtpTransport, mtaSts: false } });
  assert.equal((await restarted.deliverNext()).status, 'accepted_by_smtp');
  assert.deepEqual(await query(`SELECT * FROM ${table}`), []);
});
