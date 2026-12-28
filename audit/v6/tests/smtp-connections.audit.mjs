// Phase D, delivery 3: the user's own SMTP server, against a local TLS server with its own certificate.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SMTPServer } from 'smtp-server';
import { both } from '../../v5/tests/helpers.mjs';
import { sink } from '../../v2/tests/helpers.mjs';

const dir = mkdtempSync(join(tmpdir(), 'postry-tls-'));
test.after(() => rmSync(dir, { recursive: true, force: true }));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', join(dir, 'k'), '-out', join(dir, 'c'), '-days', '1',
  '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], { stdio: 'ignore' });
const key = readFileSync(join(dir, 'k'));
const ca = readFileSync(join(dir, 'c'));

const encryption = { activeKey: 'k1', keys: { k1: Buffer.alloc(32, 7) } };
const oauth = { microsoft: { clientId: 'mid', tenant: 'contoso.example' } };
const address = 'person@example.test';

// A token endpoint that always grants.
function tokens() {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url: String(url), form: new URLSearchParams(init.body) });
    return new Response(JSON.stringify({ access_token: `access-${calls.length}`, refresh_token: `refresh-${calls.length}`, expires_in: 3600 }));
  };
  return { calls, fetch };
}

async function relay(t, state = {}) {
  Object.assign(state, { password: 'app-secret', received: [], logins: [], drop: false }, state);
  const server = new SMTPServer({
    secure: true, key, cert: ca, authMethods: ['PLAIN', 'XOAUTH2'], logger: false,
    onAuth(auth, session, done) {
      state.logins.push({ method: auth.method, user: auth.username, secret: auth.password ?? auth.accessToken });
      const good = auth.method === 'XOAUTH2' ? auth.accessToken.startsWith('access-') && !state.refuseToken : auth.password === state.password;
      if (good) return done(null, { user: auth.username });
      return done(null, auth.method === 'XOAUTH2' ? { data: { status: '401' } } : {});
    },
    onData(stream, session, done) {
      let data = '';
      stream.on('data', (chunk) => { data += chunk; });
      stream.on('end', () => {
        state.received.push({ to: session.envelope.rcptTo.map((item) => item.address), data });
        if (state.drop) for (const connection of server.connections) connection._socket.destroy();
        else done();
      });
    },
  });
  server.on('error', () => {});
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  state.port = server.server.address().port;
  return state;
}

const options = (extra = {}) => ({ encryption, oauth, providerFetch: tokens().fetch, providerSending: true, smtpConnections: { allowPrivateHosts: true, ca }, ...extra });
const settings = (server, extra = {}) => ({ address, host: '127.0.0.1', port: server.port, secure: 'tls', password: 'app-secret', ...extra });
const mail = { from: address, to: ['to@dest.example'], subject: 's', text: 't' };
const connected = async (t, start, extra) => {
  const server = await relay(t);
  const env = await start(options(extra));
  const connection = await env.store.addSmtpConnection({ apiKey: env.key, ...settings(server) });
  return { server, env, store: env.store, apiKey: env.key, connection };
};

both(test, 'an app password sends through the user server, bcc hidden, secret sealed', async (t, start, backend) => {
  const { server, env, store, apiKey, connection } = await connected(t, start);
  assert.deepEqual([connection.provider, connection.account, connection.status, connection.scopes], ['smtp', address, 'active', []]);
  assert.ok(!JSON.stringify(await store.listConnections({ apiKey })).includes('app-secret'));
  const [{ secret }] = await env.query(`SELECT secret FROM ${backend === 'postgres' ? 'postry_' : ''}provider_connections`);
  assert.ok(!secret.includes('app-secret'));
  const { id } = await store.send({ apiKey, ...mail, bcc: ['hidden@dest.example'] });
  assert.equal((await store.deliverNext()).status, 'accepted_by_smtp');
  assert.deepEqual(server.received[0].to.toSorted(), ['hidden@dest.example', 'to@dest.example']);
  assert.ok(!server.received[0].data.includes('hidden@'));
  assert.deepEqual((await store.getMessage({ apiKey, id })).via, { provider: 'smtp', account: address });
  assert.equal((await store.verifyConnection({ apiKey, id: connection.id })).status, 'active');
  await assert.rejects(async () => store.send({ apiKey: env.otherKey, ...mail }), /sender domain/);
});

both(test, 'OAuth2 signs in with XOAUTH2 and asks Microsoft for the SMTP scope', async (t, start) => {
  const fake = tokens();
  const server = await relay(t);
  const env = await start(options({ providerFetch: fake.fetch }));
  await env.store.addSmtpConnection({ apiKey: env.key, ...settings(server, { password: undefined, oauth2: { provider: 'microsoft', refreshToken: 'mine' } }) });
  assert.equal(fake.calls[0].form.get('scope'), 'https://outlook.office.com/SMTP.Send offline_access');
  await env.store.send({ apiKey: env.key, ...mail });
  assert.equal((await env.store.deliverNext()).status, 'accepted_by_smtp');
  assert.deepEqual(server.logins.map((login) => [login.method, login.secret]), [['XOAUTH2', 'access-1'], ['XOAUTH2', 'access-1']]);
  server.refuseToken = true;
  await assert.rejects(env.store.addSmtpConnection({ apiKey: env.key, ...settings(server, { password: undefined, oauth2: { provider: 'microsoft', refreshToken: 'mine' } }) }), /could not be used/);
});

both(test, 'private destinations and weak settings are refused', async (t, start) => {
  const env = await start(options({ smtpConnections: { ca } }));
  const add = (extra) => env.store.addSmtpConnection({ apiKey: env.key, address, host: 'smtp.example.test', password: 'p', ...extra });
  for (const host of ['127.0.0.1', '10.0.0.5', '169.254.169.254', '::1', '::ffff:127.0.0.1', 'localhost']) {
    await assert.rejects(add({ host }), /SMTP_PRIVATE_HOST_BLOCKED/, host);
  }
  await assert.rejects(add({ port: 22 }), /port must be/);
  await assert.rejects(add({ secure: false }), /secure must be/);
  await assert.rejects(add({ secure: 'starttls' }), /secure must be/);
  await assert.rejects(add({ oauth2: { provider: 'google', refreshToken: 'r' } }), /exactly one/);
  await assert.rejects(add({ host: 'bad host\r\n' }), /host is invalid/);
  assert.deepEqual(await env.store.listConnections({ apiKey: env.key }), []);
});

both(test, 'nothing is stored without a verified TLS sign-in', async (t, start) => {
  const server = await relay(t);
  const env = await start(options());
  const add = (store, extra) => store.addSmtpConnection({ apiKey: env.key, ...settings(server, extra) });
  await assert.rejects(add(env.store, { password: 'wrong' }), /could not be used \(SMTP_/);
  const plain = await sink(t);
  await assert.rejects(add(env.store, { port: plain.port, secure: 'required-starttls' }), /SMTP_STARTTLS_REQUIRED/);
  const untrusting = await env.reopen(options({ smtpConnections: { allowPrivateHosts: true } }));
  await assert.rejects(add(untrusting, {}), /SELF_SIGNED|CERT/);
  assert.deepEqual(await untrusting.listConnections({ apiKey: env.key }), []);
  assert.equal(server.logins.length, 1, 'no password reaches an unverified server');
});

both(test, 'the private address rule also applies when sending', async (t, start) => {
  const { server, env, apiKey } = await connected(t, start);
  await env.store.send({ apiKey, ...mail });
  const strict = await env.reopen(options({ smtpConnections: { ca } }));
  assert.equal((await strict.deliverNext()).status, 'bounced');
  assert.equal(server.received.length, 0);
  assert.deepEqual(await strict.listSuppressions({ apiKey }), []);
});

both(test, 'a refused sign-in waits; an unknown outcome or a removed connection never goes elsewhere', async (t, start) => {
  const fallback = await sink(t);
  const { server, store, apiKey, connection } = await connected(t, start, { smtpTransport: { host: '127.0.0.1', port: fallback.port, secure: 'starttls', retryDelayMs: 0 } });
  server.password = 'changed';
  const first = await store.send({ apiKey, ...mail });
  assert.equal((await store.deliverNext()).status, 'queued');
  server.password = 'app-secret';
  server.drop = true;
  assert.equal((await store.deliverNext()).status, 'delivery_uncertain');
  assert.equal(await store.deliverNext(), null);
  assert.equal((await store.getMessage({ apiKey, id: first.id })).status, 'delivery_uncertain');
  await store.send({ apiKey, ...mail, subject: 'two' });
  await store.removeConnection({ apiKey, id: connection.id });
  assert.equal((await store.deliverNext()).status, 'bounced');
  assert.deepEqual([server.received.length, fallback.received.length], [1, 0]);
});
