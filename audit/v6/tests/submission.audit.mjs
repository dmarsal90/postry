// Phase E, delivery 5: submission with AUTH over TLS. Loopback only, self-signed certificate made for the run.
import assert from 'node:assert/strict';
import test from 'node:test';
import net from 'node:net';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LocalBlobStore } from '../../../src/attachments.js';
import { both } from '../../v5/tests/helpers.mjs';

const dir = mkdtempSync(join(tmpdir(), 'postry-submit-'));
test.after(() => rmSync(dir, { recursive: true, force: true }));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), '-days', '1',
  '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
const key = readFileSync(join(dir, 'k'));
const cert = readFileSync(join(dir, 'c'));

// A client just large enough for the dialogue: one command, one final reply line.
const open = new Set();
async function client(port, { implicit = false } = {}) {
  let socket;
  let buffer = '';
  let waiting;
  const read = () => {
    const match = /^(?:\d{3}-.*\r\n)*(\d{3}) .*\r\n/.exec(buffer);
    if (match && waiting) { buffer = buffer.slice(match[0].length); const done = waiting; waiting = undefined; done(match[0]); }
  };
  const attach = (next) => { socket = next; socket.setEncoding('utf8'); socket.on('data', (chunk) => { buffer += chunk; read(); }); socket.on('error', () => {}); };
  const reply = () => new Promise((resolve) => { waiting = resolve; read(); });
  const say = (line) => { socket.write(`${line}\r\n`); return reply(); };
  attach(implicit ? tls.connect({ port, host: '127.0.0.1', ca: cert }) : net.connect(port, '127.0.0.1'));
  await reply();
  const session = {
    say,
    capabilities: () => say('EHLO test'),
    async startTls() {
      await say('STARTTLS');
      const plain = socket;
      plain.removeAllListeners('data');
      attach(tls.connect({ socket: plain, ca: cert, servername: 'localhost' }));
      await new Promise((resolve) => socket.once('secureConnect', resolve));
      return say('EHLO test');
    },
    auth: (secret) => say(`AUTH PLAIN ${Buffer.from(`\0anyone\0${secret}`).toString('base64')}`),
    async send(from, to, data) {
      await say('RSET');
      const first = await say(`MAIL FROM:<${from}>`);
      if (!first.startsWith('250')) return first;
      for (const address of to) await say(`RCPT TO:<${address}>`);
      await say('DATA');
      return say(`${data}\r\n.`);
    },
    close: () => socket.destroy(),
  };
  open.add(session);
  return session;
}

const mime = (from, to, extra = [], id = '<m1@client.test>') => [`From: Ana <${from}>`, `To: ${to}`, 'Subject: from a client', `Message-ID: ${id}`, ...extra, '', 'hello'].join('\r\n');

async function setup(t, start, backend) {
  const files = mkdtempSync(join(tmpdir(), 'postry-files-'));
  t.after(() => rmSync(files, { recursive: true, force: true }));
  // Registered first, so it runs before the store closes and waits for its connections.
  t.after(() => { for (const session of open) session.close(); open.clear(); });
  const env = await start(backend === 'postgres' ? { attachmentStore: new LocalBlobStore(files) } : {});
  const server = await env.store.listenSubmission({ key, cert });
  const signedIn = async (secret, options) => {
    const session = await client(server.port, options);
    t.after(() => session.close());
    await session.capabilities();
    await session.startTls();
    assert.match(await session.auth(secret), /^235/);
    return session;
  };
  return { ...env, server, signedIn };
}

both(test, 'a password is only accepted over TLS and only a sending key gets in', async (t, start, backend) => {
  const { store, key: apiKey, server, signedIn } = await setup(t, start, backend);
  const plain = await client(server.port);
  t.after(() => plain.close());
  // smtp-server announces AUTH before STARTTLS and refuses it there; a good password gets nowhere in clear text.
  await plain.capabilities();
  assert.match(await plain.auth(apiKey), /^538/);
  assert.match(await plain.say('MAIL FROM:<x@a.test>'), /^530/);
  assert.match(await plain.startTls(), /AUTH/);
  assert.match(await plain.auth('ptry_not_a_real_key_at_all_000000'), /^535/);
  await signedIn(apiKey);
  await assert.rejects(async () => store.listenSubmission({}), /TLS key and cert/);
  await assert.rejects(async () => store.listenSubmission({ key, cert, host: '0.0.0.0' }), /allowPublicSmtp/);

  const implicit = await store.listenSubmission({ key, cert, implicitTls: true });
  const secure = await client(implicit.port, { implicit: true });
  t.after(() => secure.close());
  assert.match(await secure.capabilities(), /AUTH/);
  assert.match(await secure.auth(apiKey), /^235/);
});

both(test, 'a submitted message is queued like any other send', async (t, start, backend) => {
  const { store, key: apiKey, signedIn } = await setup(t, start, backend);
  const session = await signedIn(apiKey);
  const data = ['From: x@a.test', 'To: one@remote.test', 'Cc: two@remote.test', 'Subject: files', 'Message-ID: <f@client.test>', 'In-Reply-To: <o@remote.test>',
    'Content-Type: multipart/mixed; boundary=b', '', '--b', 'Content-Type: text/plain', '', 'see file', '--b', 'Content-Type: text/plain',
    'Content-Disposition: attachment; filename=a.txt', '', 'FILE', '--b--'].join('\r\n');
  const recipients = ['one@remote.test', 'two@remote.test', 'hidden@remote.test'];
  const reply = await session.send('x@a.test', recipients, data);
  assert.match(reply, /^250 .*Queued as /);
  const id = /Queued as (\S+)/.exec(reply)[1];
  const stored = await store.getMessage({ apiKey, id });
  assert.deepEqual([stored.to, stored.cc, stored.bcc, stored.subject, stored.headers['in-reply-to']], [['one@remote.test'], ['two@remote.test'], ['hidden@remote.test'], 'files', '<o@remote.test>']);
  assert.equal((await store.getAttachment({ apiKey, id, index: 0 })).content.toString().trim(), 'FILE');
  assert.match(await session.send('x@a.test', recipients, data), new RegExp(id));
  assert.equal((await store.listMessages({ apiKey })).length, 1);
});

both(test, 'submission cannot send as somebody else', async (t, start, backend) => {
  const { store, key: apiKey, query, signedIn } = await setup(t, start, backend);
  const prefix = backend === 'postgres' ? 'postry_' : '';
  const [{ tenant_id: tenantId, project_id: projectId }] = await query(`SELECT tenant_id,project_id FROM ${prefix}verified_domains WHERE domain='a.test'`);
  const mailbox = await store.createMailbox({ apiKey, address: 'mine@a.test' });
  const user = await store.createUser({ tenantId, email: 'ana@example.test', name: 'Ana' });
  await store.setMembership({ tenantId, projectId, userId: user.id, role: 'member' });
  await store.setMailboxAccess({ tenantId, projectId, userId: user.id, mailboxIds: [mailbox.id] });
  const { token } = await store.createUserToken({ tenantId, projectId, userId: user.id });
  const reader = await store.createApiKey({ tenantId, projectId, name: 'r', scopes: ['read'] });
  const elsewhere = await store.createApiKey({ tenantId, projectId, name: 'e', allowedIps: ['203.0.113.0/24'] });

  const member = await signedIn(token);
  const to = ['z@remote.test'];
  assert.match(await member.send('mine@a.test', to, mime('mine@a.test', to[0])), /^250/);
  assert.match(await member.send('boss@a.test', to, mime('boss@a.test', to[0], [], '<m2@c.test>')), /^554/);
  assert.match(await member.send('mine@a.test', to, mime('boss@a.test', to[0], [], '<m3@c.test>')), /^553/);
  assert.match(await member.send('mine@a.test', to, mime('mine@a.test', 'other@remote.test', [], '<m4@c.test>')), /^554/);
  for (const secret of [reader.secret, elsewhere.secret]) {
    const session = await client((await store.listenSubmission({ key, cert })).port);
    t.after(() => session.close());
    await session.capabilities();
    await session.startTls();
    assert.match(await session.auth(secret), /^535/);
  }
  await store.revokeUserTokens({ tenantId, userId: user.id });
  assert.match(await member.send('mine@a.test', to, mime('mine@a.test', to[0], [], '<m5@c.test>')), /^554/);
  assert.equal((await store.listMessages({ apiKey })).length, 1);
});

both(test, 'repeated wrong passwords are slowed down', async (t, start, backend) => {
  const { store, key: apiKey } = await setup(t, start, backend);
  const server = await store.listenSubmission({ key, cert, maxAuthFailuresPerMinute: 2 });
  const replies = [];
  for (const secret of ['ptry_wrong_wrong_wrong_wrong_0001', 'ptry_wrong_wrong_wrong_wrong_0002', apiKey]) {
    const session = await client(server.port);
    t.after(() => session.close());
    await session.capabilities();
    await session.startTls();
    replies.push((await session.auth(secret)).slice(0, 3));
  }
  assert.deepEqual(replies, ['535', '535', '421']);
});
