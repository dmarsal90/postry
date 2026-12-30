import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { readdirSync, statSync } from 'node:fs';
import { connect } from 'node:net';
import { join } from 'node:path';
import { Postry } from '../../../src/index.js';
import { deliver, dns, fixture, message, wait } from './helpers.mjs';

let seed = 11;
const random = (n) => (seed = (seed * 48271) % 2147483647) % n;
const junk = ['From: ', 'x@evil.test', '<', '>', '"', ':', ';', ',', '\r\n', '\n', ' ', '\t', '=?utf-8?B?', '?=', 'Content-Type: multipart/mixed; boundary=b',
  '--b', 'Content-Transfer-Encoding: base64', 'DKIM-Signature: v=1; h=from;', '\u0000', 'ÿ', '(', ')', '@', 'Subject: '];

test('fuzz: 400 malformed inbound messages get a reply and leave the listener alive', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp({ domainAuth: { verifyDmarc: true, resolver: dns({}) } });
  const replies = {};
  for (let i = 0; i < 400; i += 1) {
    const data = `${i % 2 ? 'From: x@evil.test\r\n' : ''}${Array.from({ length: random(60) }, () => junk[random(junk.length)]).join('')}`;
    const reply = (await deliver(smtp.port, { data, timeoutMs: 5000 })).slice(0, 3);
    replies[reply] = (replies[reply] ?? 0) + 1;
  }
  t.diagnostic(JSON.stringify(replies));
  assert.ok(Object.keys(replies).every((code) => /^[245]\d\d$/.test(code)), JSON.stringify(replies));
});

test('fuzz: 500 hostile HTTP requests produce no 500 and no crash', async (t) => {
  const { mail, key } = await fixture(t);
  const api = await mail.listen();
  const paths = ['/', '//[', '/api/v1/messages', '/api/v1/messages?limit=%zz', '/api/v1/domains', '/api/v1/domains/%zz/verify', '/api/v1/drafts/x/send',
    '/api/v1/templates/%E0%A4%A/render', '/api/v1/mailboxes/%00/messages', '/api/v1/events?limit=1e999', '/api/v1/mailboxes', '/api/v1/queue', '/../../etc/passwd'];
  const bodies = ['', '{', 'null', '[]', '1', '"x"', '{"__proto__":{"a":1}}', '{"to":{}}', '{"domain":{"toString":null}}', '{"variables":null}', `{"a":"${'x'.repeat(5000)}"}`];
  const methods = ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'];
  const statuses = {};
  const failures = [];
  for (let i = 0; i < 500; i += 1) {
    const method = methods[random(2) ? random(2) : random(methods.length)];
    const path = paths[random(paths.length)];
    const body = method === 'GET' ? '' : bodies[random(bodies.length)];
    const status = await new Promise((resolve) => {
      const socket = connect(api.port, '127.0.0.1');
      let out = '';
      socket.setTimeout(3000, () => { socket.destroy(); resolve('timeout'); });
      socket.on('error', () => resolve('error'));
      socket.on('data', (chunk) => { out += chunk; });
      socket.on('end', () => resolve(out.slice(9, 12) || 'empty'));
      socket.write(`${method} ${path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer ${key.secret}\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
    });
    statuses[status] = (statuses[status] ?? 0) + 1;
    if (!/^[234]\d\d$/.test(status)) failures.push(`${status} ${method} ${path} ${body.slice(0, 30)}`);
  }
  t.diagnostic(JSON.stringify(statuses));
  assert.deepEqual([...new Set(failures)].slice(0, 8), []);
});

test('recovery: SIGKILL during writes leaves a consistent SQLite database', async (t) => {
  const { mail, dataDir, key } = await fixture(t);
  await mail.close();
  const script = `import { Postry } from ${JSON.stringify(new URL('../../../src/index.js', import.meta.url).href)};
    const mail = await Postry.create({ dataDir: ${JSON.stringify(dataDir)}, queue: { maxPendingJobs: 100000 } });
    for (let i = 0; ; i += 1) console.log(mail.send({ apiKey: ${JSON.stringify(key.secret)}, from: 'x@a.test', to: ['r@b.test'], subject: 's', text: 't' }).id);`;
  const acknowledged = [];
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'pipe', 'ignore'] });
  let tail = '';
  child.stdout.on('data', (chunk) => { const lines = (tail + chunk).split('\n'); tail = lines.pop(); acknowledged.push(...lines); });
  await wait(2000);
  child.kill('SIGKILL');
  await wait(300);
  const again = await Postry.create({ dataDir });
  assert.ok(acknowledged.length > 0);
  assert.equal(again.db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  const exists = again.db.prepare('SELECT 1 FROM messages WHERE id=?');
  assert.equal(acknowledged.filter((id) => !exists.get(id)).length, 0, 'acknowledged messages were lost');
  assert.equal(again.db.prepare('SELECT count(*) AS n FROM messages m LEFT JOIN jobs j ON j.message_id=m.id WHERE j.id IS NULL').get().n, 0);
  t.diagnostic(`${acknowledged.length} acknowledged messages survived`);
  await again.close();
});

// The bound was measured on Linux (about 4 s); a Windows CI runner takes 70 s or more for the same work.
test('volume: 3000 queued messages are processed within bounds', { skip: process.platform === 'win32' && 'throughput bound measured on Linux only' }, async (t) => {
  const { mail, key } = await fixture(t, { queue: { maxPendingJobs: 5000 } });
  const start = performance.now();
  for (let i = 0; i < 3000; i += 1) mail.send(message(key.secret));
  while (mail.processNext()) {}
  const seconds = (performance.now() - start) / 1000;
  t.diagnostic(`${seconds.toFixed(1)} s, rss ${Math.round(process.memoryUsage().rss / 1e6)} MB`);
  assert.ok(seconds < 60);
});

test('memory: 20 parallel 1 MB inbound messages, 5 rounds, stay under 600 MB', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp();
  const data = `Subject: big\r\n\r\n${`${'x'.repeat(76)}\r\n`.repeat(13_000)}`;
  let peak = 0;
  const sampler = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 20);
  for (let round = 0; round < 5; round += 1) await Promise.all(Array.from({ length: 20 }, () => deliver(smtp.port, { data })));
  clearInterval(sampler);
  t.diagnostic(`peak rss ${Math.round(peak / 1e6)} MB`);
  assert.ok(peak < 600e6);
});

test('POSTRY-027 database files are not readable by other users', { skip: process.platform === 'win32' && 'Windows ignores POSIX modes' }, async (t) => {
  const { dataDir } = await fixture(t);
  const open = readdirSync(dataDir).filter((name) => statSync(join(dataDir, name)).mode & 0o077);
  assert.deepEqual(open, []);
});
