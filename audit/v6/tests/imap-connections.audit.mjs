// Phase D, delivery 4: reading a user's IMAP mailbox, against a local TLS server with its own certificate.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { both } from '../../v5/tests/helpers.mjs';

const dir = mkdtempSync(join(tmpdir(), 'postry-imap-'));
test.after(() => rmSync(dir, { recursive: true, force: true }));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), '-days', '1',
  '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
const key = readFileSync(join(dir, 'k'));
const ca = readFileSync(join(dir, 'c'));

const encryption = { activeKey: 'k1', keys: { k1: Buffer.alloc(32, 7) } };
const oauth = { microsoft: { clientId: 'mid', tenant: 'contoso.example' } };
const address = 'person@example.test';
const letter = (subject, body = 'hello') => Buffer.from(`From: Friend <friend@other.example>\r\nTo: ${address}\r\nSubject: ${subject}\r\nMessage-ID: <${subject}@other.example>\r\n\r\n${body}\r\n`);

// Just enough IMAP4rev1 for one read-only folder. Every command received is kept in `commands`.
async function imap(t, state = {}) {
  Object.assign(state, { password: 'app-secret', validity: 1, messages: [], commands: [], logins: [] }, state);
  const sockets = new Set();
  const serve = (socket) => {
    sockets.add(socket);
    socket.on('error', () => {});
    let buffer = '';
    let waiting;
    const send = (line) => socket.write(`${line}\r\n`);
    const signIn = (tag, user, secret, method) => {
      state.logins.push({ method, user, secret });
      const good = method === 'XOAUTH2' ? secret.startsWith('access-') : secret === state.password;
      send(good ? `${tag} OK signed in` : `${tag} NO [AUTHENTICATIONFAILED] refused`);
    };
    const sasl = (tag, method, data) => {
      const text = Buffer.from(data, 'base64').toString();
      if (method === 'PLAIN') { const [, user, secret] = text.split('\0'); return signIn(tag, user, secret, method); }
      return signIn(tag, /user=([^\x01]*)/.exec(text)[1], /auth=Bearer ([^\x01]*)/.exec(text)[1], method);
    };
    const handle = (line) => {
      if (waiting) { const [tag, method] = waiting; waiting = undefined; return sasl(tag, method, line); }
      const [tag, verb = '', ...rest] = line.split(' ');
      const command = [verb.toUpperCase(), ...rest].join(' ');
      state.commands.push(command);
      const name = command.split(' ')[0];
      if (name === 'CAPABILITY') { send('* CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN AUTH=XOAUTH2'); return send(`${tag} OK done`); }
      if (name === 'AUTHENTICATE') {
        if (rest[1]) return sasl(tag, rest[0].toUpperCase(), rest[1]);
        waiting = [tag, rest[0].toUpperCase()];
        return send('+ ');
      }
      if (name === 'LIST') { send(`* LIST (\\HasNoChildren) "/" ${rest.at(-1) === '""' ? '""' : 'INBOX'}`); return send(`${tag} OK done`); }
      if (name === 'EXAMINE') {
        send(`* ${state.messages.length} EXISTS`);
        send(`* OK [UIDVALIDITY ${state.validity}] ok`);
        send(`* OK [UIDNEXT ${(state.messages.at(-1)?.uid ?? 0) + 1}] ok`);
        return send(`${tag} OK [READ-ONLY] done`);
      }
      if (command.startsWith('UID SEARCH')) {
        const from = Number(/(\d+):\*/.exec(command)[1]);
        const newest = state.messages.at(-1)?.uid;
        // As real servers do, n:* includes the newest message even when it is below n.
        send(`* SEARCH ${state.messages.map((item) => item.uid).filter((uid) => uid >= from || uid === newest).join(' ')}`.trimEnd());
        return send(`${tag} OK done`);
      }
      if (command.startsWith('UID FETCH')) {
        const uid = Number(rest[1]);
        const index = state.messages.findIndex((item) => item.uid === uid);
        if (index >= 0) {
          const limit = Number(/<0\.(\d+)>/.exec(command)?.[1] ?? Infinity);
          const raw = state.ignorePartial ? state.messages[index].raw : state.messages[index].raw.subarray(0, limit);
          socket.write(`* ${index + 1} FETCH (UID ${uid} BODY[]<0> {${raw.length}}\r\n`);
          socket.write(raw);
          send(')');
        }
        return send(`${tag} OK done`);
      }
      if (name === 'LOGOUT') { send('* BYE'); send(`${tag} OK done`); return socket.end(); }
      return send(`${tag} OK done`);
    };
    socket.on('data', (chunk) => {
      buffer += chunk;
      for (let end; (end = buffer.indexOf('\r\n')) >= 0;) { const line = buffer.slice(0, end); buffer = buffer.slice(end + 2); handle(line); }
    });
    send('* OK ready');
  };
  const server = state.plain ? net.createServer(serve) : tls.createServer({ key, cert: ca }, serve);
  server.on('tlsClientError', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const socket of sockets) socket.destroy(); return new Promise((resolve) => server.close(resolve)); });
  state.port = server.address().port;
  state.add = (...subjects) => { for (const subject of subjects) state.messages.push({ uid: (state.messages.at(-1)?.uid ?? 0) + 1, raw: letter(subject) }); };
  return state;
}

const options = (extra = {}) => ({ encryption, oauth, providerSending: true, smtpConnections: { allowPrivateHosts: true, ca }, ...extra });
const settings = (server, extra = {}) => ({ address, host: '127.0.0.1', port: server.port, secure: 'tls', password: 'app-secret', ...extra });
async function connected(t, start, extra) {
  const server = await imap(t);
  server.add('one', 'two');
  const env = await start(options(extra));
  const mailbox = await env.store.createMailbox({ apiKey: env.key, address: 'in@a.test' });
  const connection = await env.store.addImapConnection({ apiKey: env.key, ...settings(server), mailboxId: mailbox.id });
  const sync = (store = env.store, input) => store.syncConnection({ apiKey: env.key, id: connection.id, ...input });
  const inbox = async (store = env.store) => (await store.listMailboxMessages({ apiKey: env.key, mailboxId: mailbox.id })).map((item) => item.subject).toSorted();
  return { server, env, mailbox, connection, sync, inbox };
}
const counts = ({ imported, duplicates, skipped, hasMore }) => [imported, duplicates, skipped, hasMore];

both(test, 'new mail is copied once, read-only, with the secret sealed', async (t, start, backend) => {
  const { server, env, connection, sync, inbox } = await connected(t, start);
  assert.deepEqual([connection.provider, connection.account, connection.status], ['imap', address, 'active']);
  assert.deepEqual(counts(await sync()), [2, 0, 0, false]);
  assert.deepEqual(counts(await sync()), [0, 0, 0, false]);
  server.add('three');
  assert.deepEqual(counts(await sync()), [1, 0, 0, false]);
  assert.deepEqual(await inbox(), ['one', 'three', 'two']);
  const stored = await env.store.listConnections({ apiKey: env.key });
  assert.ok(!JSON.stringify(stored).includes('app-secret'));
  const [{ secret }] = await env.query(`SELECT secret FROM ${backend === 'postgres' ? 'postry_' : ''}provider_connections`);
  assert.ok(!secret.includes('app-secret'));
  assert.deepEqual(server.commands.filter((command) => /^(SELECT|STORE|UID STORE|APPEND|EXPUNGE|DELETE)\b/.test(command)), []);
  assert.equal((await env.store.listEvents({ apiKey: env.key })).filter((event) => event.type === 'inbound.received').length, 3);
  assert.equal((await env.store.verifyConnection({ apiKey: env.key, id: connection.id })).status, 'active');
});

both(test, 'renumbering, reconnecting and restarting never store a message twice', async (t, start) => {
  const { server, env, mailbox, sync, inbox } = await connected(t, start);
  await sync();
  server.validity = 2;
  assert.deepEqual(counts(await sync()), [0, 2, 0, false]);
  const restarted = await env.reopen(options());
  assert.deepEqual(counts(await sync(restarted)), [0, 0, 0, false]);
  const again = await restarted.addImapConnection({ apiKey: env.key, ...settings(server), mailboxId: mailbox.id });
  assert.deepEqual(counts(await restarted.syncConnection({ apiKey: env.key, id: again.id })), [0, 2, 0, false]);
  assert.deepEqual(await inbox(restarted), ['one', 'two']);
  assert.equal((await restarted.listConnections({ apiKey: env.key })).length, 1);
});

both(test, 'batches are bounded, oversized mail is left behind and a full mailbox resumes later', async (t, start) => {
  const { server, env, sync, inbox } = await connected(t, start, { limits: { storedBytes: 600 } });
  server.messages[0].raw = letter('huge', 'x'.repeat(11 * 1024 * 1024));
  server.add('three', 'four', 'five', 'six');
  assert.deepEqual(counts(await sync(env.store, { limit: 2 })), [1, 0, 1, true]);
  const full = await sync();
  assert.equal(full.stopped, 'mailbox_full');
  const kept = await inbox();
  const roomy = await env.reopen(options());
  await sync(roomy);
  assert.equal((await inbox(roomy)).length, 5);
  assert.ok(kept.length < 5);
  await assert.rejects(async () => sync(roomy, { limit: 0 }), /limit must be/);
  await assert.rejects(async () => sync(roomy, { limit: 201 }), /limit must be/);
  server.ignorePartial = true;
  server.messages.push({ uid: 7, raw: letter('endless', 'x'.repeat(11 * 1024 * 1024)) });
  await assert.rejects(async () => sync(roomy), /could not be used/);
});

both(test, 'OAuth2 signs in with XOAUTH2 and asks Microsoft for the IMAP scope', async (t, start) => {
  const scopes = [];
  const providerFetch = async (url, init) => {
    scopes.push(new URLSearchParams(init.body).get('scope'));
    return new Response(JSON.stringify({ access_token: `access-${scopes.length}`, refresh_token: `refresh-${scopes.length}`, expires_in: 3600 }));
  };
  const server = await imap(t);
  server.add('one');
  const env = await start(options({ providerFetch }));
  const mailbox = await env.store.createMailbox({ apiKey: env.key, address: 'in@a.test' });
  const connection = await env.store.addImapConnection({ apiKey: env.key, mailboxId: mailbox.id, ...settings(server, { password: undefined, oauth2: { provider: 'microsoft', refreshToken: 'mine' } }) });
  assert.equal((await env.store.syncConnection({ apiKey: env.key, id: connection.id })).imported, 1);
  assert.deepEqual(scopes, ['https://outlook.office.com/IMAP.AccessAsUser.All offline_access']);
  assert.deepEqual(server.logins.map((login) => [login.method, login.secret]), [['XOAUTH2', 'access-1'], ['XOAUTH2', 'access-1']]);
});

both(test, 'private destinations, weak settings and unverified servers are refused', async (t, start) => {
  const server = await imap(t);
  const env = await start(options());
  const mailbox = await env.store.createMailbox({ apiKey: env.key, address: 'in@a.test' });
  const add = (store, extra) => store.addImapConnection({ apiKey: env.key, mailboxId: mailbox.id, ...settings(server, extra) });
  await assert.rejects(async () => add(env.store, { password: 'wrong' }), /AUTHENTICATION_FAILED/);
  const logins = server.logins.length;
  const plain = await imap(t, { plain: true });
  await assert.rejects(async () => add(env.store, { port: plain.port, secure: 'required-starttls' }), /could not be used/);
  await assert.rejects(async () => add(env.store, { secure: false }), /secure must be/);
  await assert.rejects(async () => add(env.store, { folder: 'a\r\nb' }), /folder is invalid/);
  const untrusting = await env.reopen(options({ smtpConnections: { allowPrivateHosts: true } }));
  await assert.rejects(async () => add(untrusting, {}), /SELF_SIGNED|CERT/);
  const strict = await env.reopen(options({ smtpConnections: { ca } }));
  for (const host of ['127.0.0.1', '10.0.0.5', '169.254.169.254', '::1', 'localhost']) {
    await assert.rejects(async () => add(strict, { host, port: 993 }), /IMAP_PRIVATE_HOST_BLOCKED/, host);
  }
  await assert.rejects(async () => add(strict, { port: 22 }), /port must be/);
  assert.deepEqual(await strict.listConnections({ apiKey: env.key }), []);
  assert.equal(server.logins.length + plain.logins.length, logins, 'no password reaches an unverified server');
});

both(test, 'another tenant cannot use the connection or the mailbox, and IMAP never sends', async (t, start) => {
  const { server, env, mailbox, connection } = await connected(t, start);
  await assert.rejects(async () => env.store.syncConnection({ apiKey: env.otherKey, id: connection.id }), /connection not found/);
  await assert.rejects(async () => env.store.addImapConnection({ apiKey: env.otherKey, mailboxId: mailbox.id, ...settings(server) }), /mailbox not found/);
  await assert.rejects(async () => env.store.send({ apiKey: env.key, from: address, to: ['to@dest.example'], subject: 's', text: 't' }), /sender domain/);
  await env.store.deleteMailbox({ apiKey: env.key, id: mailbox.id });
  await assert.rejects(async () => env.store.syncConnection({ apiKey: env.key, id: connection.id }), /mailbox not found/);
});

both(test, 'imported mail goes through the scanner and a failing scanner imports nothing', async (t, start) => {
  let down = true;
  const scanner = { scan: async () => { if (down) throw new Error('down'); return { verdict: 'spam' }; } };
  const { env, mailbox, sync, inbox } = await connected(t, start, { scanner });
  await assert.rejects(async () => sync(), /scanner failed/);
  assert.deepEqual(await inbox(), []);
  down = false;
  assert.deepEqual(counts(await sync()), [2, 0, 0, false]);
  const stored = await env.store.listMailboxMessages({ apiKey: env.key, mailboxId: mailbox.id });
  assert.deepEqual(stored.map((item) => [item.status, item.scan]), [['quarantined', 'spam'], ['quarantined', 'spam']]);
});
