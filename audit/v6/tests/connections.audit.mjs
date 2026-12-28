// Phase D, delivery 1: provider connections with OAuth2 + PKCE, against a simulated provider.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { both } from '../../v5/tests/helpers.mjs';
import { sink } from '../../v2/tests/helpers.mjs';

const encryption = { activeKey: 'k1', keys: { k1: Buffer.alloc(32, 7) } };
const oauth = { google: { clientId: 'gid', clientSecret: 'gsecret' }, microsoft: { clientId: 'mid', tenant: 'contoso.example' } };
const redirectUri = 'http://127.0.0.1:8080/callback';
const GOOGLE_GRANT = 'https://www.googleapis.com/auth/gmail.send https://www.googleapis.com/auth/gmail.metadata';

// Answers as the token, revoke and profile endpoints would, and records every request.
function provider(overrides = {}) {
  const state = { calls: [], issued: 0, expiresIn: 3600, scope: GOOGLE_GRANT, account: 'Person@Example.test', tokenError: null, ...overrides };
  state.fetch = async (url, init = {}) => {
    const form = new URLSearchParams(init.body ?? '');
    state.calls.push({ url: String(url), form, headers: init.headers ?? {} });
    const reply = (status, body) => new Response(body === null ? '' : JSON.stringify(body), { status });
    if (String(url).endsWith('/revoke')) return reply(200, null);
    if (String(url).endsWith('/token')) {
      if (state.tokenError) return reply(400, { error: state.tokenError, error_description: 'secret-detail' });
      state.issued += 1;
      const first = form.get('grant_type') === 'authorization_code';
      return reply(200, { access_token: `access-${state.issued}`, expires_in: state.expiresIn, scope: state.scope,
        ...(first || String(url).includes('microsoft') ? { refresh_token: `refresh-${state.issued}` } : {}) });
    }
    return reply(200, String(url).includes('graph') ? { mail: null, userPrincipalName: state.account } : { emailAddress: state.account });
  };
  return state;
}
const options = (fake, extra = {}) => ({ encryption, oauth, providerFetch: fake.fetch, ...extra });
const connect = async (store, apiKey, name = 'google') => {
  const started = await store.startConnection({ apiKey, provider: name, redirectUri });
  const url = new URL(started.authorizationUrl);
  return { url, state: url.searchParams.get('state'), connection: await store.completeConnection({ apiKey, state: url.searchParams.get('state'), code: 'the-code' }) };
};
const table = (backend) => (backend === 'postgres' ? 'postry_provider_connections' : 'provider_connections');

both(test, 'connecting uses PKCE once and keeps tokens sealed and private', async (t, start, backend) => {
  const fake = provider();
  const env = await start(options(fake));
  const { store, key: apiKey } = env;
  const { url, state, connection } = await connect(store, apiKey);
  assert.equal(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.deepEqual([url.searchParams.get('access_type'), url.searchParams.get('code_challenge_method'), url.searchParams.get('redirect_uri')], ['offline', 'S256', redirectUri]);
  const exchange = fake.calls[0].form;
  assert.equal(createHash('sha256').update(exchange.get('code_verifier')).digest('base64url'), url.searchParams.get('code_challenge'));
  assert.equal(connection.account, 'person@example.test');
  assert.equal(connection.status, 'active');
  assert.ok(!JSON.stringify([connection, await store.listConnections({ apiKey })]).match(/access-|refresh-|secret/));
  const [{ secret }] = await env.query(`SELECT secret FROM ${table(backend)}`);
  assert.ok(!secret.includes('refresh-') && !secret.includes('access-'));
  await assert.rejects(store.completeConnection({ apiKey, state, code: 'the-code' }), /not found or expired/);
});

both(test, 'a connection belongs to its project', async (t, start) => {
  const env = await start(options(provider()));
  const { store, key: apiKey, otherKey } = env;
  const started = await store.startConnection({ apiKey, provider: 'google', redirectUri });
  const state = new URL(started.authorizationUrl).searchParams.get('state');
  await assert.rejects(store.completeConnection({ apiKey: otherKey, state, code: 'c' }), /not found/);
  const { id } = await store.completeConnection({ apiKey, state, code: 'c' });
  assert.deepEqual(await store.listConnections({ apiKey: otherKey }), []);
  await assert.rejects(store.verifyConnection({ apiKey: otherKey, id }), /not found/);
  await assert.rejects(store.removeConnection({ apiKey: otherKey, id }), /not found/);
  assert.equal((await store.listConnections({ apiKey })).length, 1);
});

both(test, 'what cannot be done safely is refused', async (t, start, backend) => {
  const fake = provider();
  const env = await start(options(fake));
  const { store, key: apiKey } = env;
  const begin = (input) => store.startConnection({ apiKey, provider: 'google', redirectUri, ...input });
  await assert.rejects(begin({ provider: 'yahoo' }), /google or microsoft/);
  for (const bad of ['http://evil.example/cb', 'https://u:p@app.example/cb', 'https://app.example/cb#x', 'nope']) await assert.rejects(begin({ redirectUri: bad }), /redirectUri/);
  const stateOf = async () => new URL((await begin()).authorizationUrl).searchParams.get('state');

  fake.scope = 'https://www.googleapis.com/auth/gmail.send';
  await assert.rejects(store.completeConnection({ apiKey, state: await stateOf(), code: 'c' }), /not all granted/);
  fake.scope = GOOGLE_GRANT;
  fake.tokenError = 'invalid_grant';
  const failed = await store.completeConnection({ apiKey, state: await stateOf(), code: 'the-code' }).catch((error) => error);
  assert.equal(failed.code, 'invalid_grant');
  assert.ok(!/secret-detail|the-code|gsecret/.test(failed.message));
  assert.deepEqual(await env.query(`SELECT id FROM ${table(backend)}`), []);

  fake.tokenError = null;
  const stale = await stateOf();
  await env.query(`UPDATE ${table(backend)} SET expires_at='2000-01-01T00:00:00.000Z'`);
  await assert.rejects(store.completeConnection({ apiKey, state: stale, code: 'c' }), /expired/);
});

both(test, 'providers need encryption and a registration', async (t, start) => {
  const env = await start({ oauth: { google: { clientId: 'gid' } }, providerFetch: provider().fetch });
  await assert.rejects(env.store.startConnection({ apiKey: env.key, provider: 'google', redirectUri }), /encryption/);
  const sealed = await start({ encryption, providerFetch: provider().fetch });
  await assert.rejects(sealed.store.startConnection({ apiKey: sealed.key, provider: 'google', redirectUri }), /not configured/);
});

both(test, 'tokens refresh, rotate, and a refused refresh revokes the connection', async (t, start) => {
  const fake = provider({ expiresIn: 1, scope: 'User.Read Mail.Send', account: 'person@contoso.example' });
  const env = await start(options(fake));
  const { connection, url } = await connect(env.store, env.key, 'microsoft');
  assert.equal(url.pathname, '/contoso.example/oauth2/v2.0/authorize');
  await env.store.verifyConnection({ apiKey: env.key, id: connection.id });
  await env.store.verifyConnection({ apiKey: env.key, id: connection.id });
  const refreshes = fake.calls.filter(({ form }) => form.get('grant_type') === 'refresh_token');
  assert.deepEqual(refreshes.map(({ form }) => form.get('refresh_token')), ['refresh-1', 'refresh-2']);
  assert.equal(refreshes[0].form.get('client_secret'), null);
  fake.tokenError = 'invalid_grant';
  await assert.rejects(env.store.verifyConnection({ apiKey: env.key, id: connection.id }), /authorized again/);
  assert.equal((await env.store.listConnections({ apiKey: env.key }))[0].status, 'revoked');
});

both(test, 'a provider outage does not revoke the connection', async (t, start) => {
  const fake = provider({ expiresIn: 1 });
  const env = await start(options(fake));
  const { connection } = await connect(env.store, env.key);
  fake.tokenError = 'temporarily_unavailable';
  await assert.rejects(env.store.verifyConnection({ apiKey: env.key, id: connection.id }), /temporarily_unavailable/);
  assert.equal((await env.store.listConnections({ apiKey: env.key }))[0].status, 'active');
});

both(test, 'reconnecting replaces, tokens survive restart and key rotation, removing revokes', async (t, start) => {
  const fake = provider({ expiresIn: 1 });
  const env = await start(options(fake));
  await connect(env.store, env.key);
  const { connection } = await connect(env.store, env.key);
  assert.equal((await env.store.listConnections({ apiKey: env.key })).length, 1);
  const rotated = { activeKey: 'k2', keys: { ...encryption.keys, k2: Buffer.alloc(32, 8) } };
  const next = await env.reopen(options(fake, { encryption: rotated }));
  assert.ok((await next.reencrypt()).rows >= 1);
  const last = await env.reopen(options(fake, { encryption: { activeKey: 'k2', keys: { k2: rotated.keys.k2 } } }));
  await last.verifyConnection({ apiKey: env.key, id: connection.id });
  assert.deepEqual(await last.removeConnection({ apiKey: env.key, id: connection.id }), { deleted: true, revoked: true });
  assert.equal(fake.calls.at(-1).form.get('token'), 'refresh-2');
  assert.deepEqual(await last.listConnections({ apiKey: env.key }), []);
});

both(test, 'the HTTP API drives the whole flow', async (t, start, backend) => {
  const env = await start(options(provider()));
  const server = backend === 'postgres' ? await env.store.listenApi({ port: 0 }) : await env.store.listen({ port: 0 });
  t.after(() => server.close());
  const call = async (method, path, body) => {
    const response = await fetch(`http://127.0.0.1:${server.port}/api/v1/${path}`, { method, headers: { authorization: `Bearer ${env.key}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    return [response.status, await response.json()];
  };
  const [created, started] = await call('POST', 'connections', { provider: 'google', redirectUri });
  assert.equal(created, 201);
  const [, connection] = await call('POST', 'connections/complete', { state: new URL(started.authorizationUrl).searchParams.get('state'), code: 'c' });
  assert.equal((await call('GET', 'connections'))[1].data.length, 1);
  assert.equal((await call('POST', `connections/${connection.id}/verify`))[0], 200);
  assert.equal((await call('DELETE', `connections/${connection.id}`))[1].deleted, true);
});

// Delivery 2: sending through the connected account.
function mailbox(fake) {
  fake.sent = [];
  fake.sendReply = () => new Response('', { status: 202 });
  const auth = fake.fetch;
  fake.fetch = async (url, init = {}) => {
    if (!/messages\/send|sendMail/.test(String(url))) return auth(url, init);
    const microsoft = String(url).includes('graph');
    fake.sent.push({ url: String(url), headers: init.headers, mime: microsoft ? Buffer.from(init.body, 'base64').toString() : init.body });
    return fake.sendReply();
  };
  return fake;
}
const person = 'person@example.test';
const mail = { from: person, to: ['to@dest.example'], subject: 's', text: 't' };
const sending = async (start, extra = {}, fakeOptions = {}) => {
  const fake = mailbox(provider(fakeOptions));
  const env = await start(options(fake, { providerSending: true, ...extra }));
  await connect(env.store, env.key, fakeOptions.name ?? 'google');
  return { fake, env, store: env.store, apiKey: env.key };
};
const deliver = (store) => store.deliverNext();
const statusOf = async (store, apiKey, id) => (await store.getMessage({ apiKey, id })).status;

both(test, 'mail from a connected account leaves through its provider, once', async (t, start) => {
  const { fake, store, apiKey } = await sending(start);
  const { id } = await store.send({ apiKey, ...mail });
  assert.equal((await deliver(store)).status, 'accepted_by_smtp');
  assert.equal(await deliver(store), null);
  assert.equal(fake.sent.length, 1);
  assert.equal(fake.sent[0].url, 'https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=media');
  assert.match(fake.sent[0].mime, /^From: <?person@example\.test>?\r$/m);
  assert.match(fake.sent[0].headers.authorization, /^Bearer access-/);
  assert.deepEqual((await store.getMessage({ apiKey, id })).via, { provider: 'google', account: person });
});

both(test, 'Microsoft receives the same MIME in base64', async (t, start) => {
  const { fake, store, apiKey } = await sending(start, {}, { name: 'microsoft', scope: 'User.Read Mail.Send' });
  await store.send({ apiKey, ...mail });
  assert.equal((await deliver(store)).status, 'accepted_by_smtp');
  assert.equal(fake.sent[0].url, 'https://graph.microsoft.com/v1.0/me/sendMail');
  assert.match(fake.sent[0].mime, /Subject: s\r\n/);
});

both(test, 'without providerSending a connected account changes nothing', async (t, start) => {
  const fake = mailbox(provider());
  const env = await start(options(fake));
  await connect(env.store, env.key);
  await assert.rejects(async () => env.store.send({ apiKey: env.key, ...mail }), /sender domain/);
  assert.equal(fake.sent.length, 0);
});

both(test, 'only the project that connected the account may use it, and bcc is refused', async (t, start) => {
  const { env, store, apiKey } = await sending(start);
  await assert.rejects(async () => store.send({ apiKey: env.otherKey, ...mail }), /sender domain/);
  await assert.rejects(async () => store.send({ apiKey, ...mail, bcc: ['hidden@dest.example'] }), /bcc/);
  await assert.rejects(async () => store.send({ apiKey, ...mail, from: 'someone@example.test' }), /sender domain/);
});

both(test, 'a rate limit waits and retries; a refusal bounces; neither suppresses', async (t, start) => {
  const { fake, env, store, apiKey } = await sending(start);
  fake.sendReply = () => new Response('', { status: 429, headers: { 'retry-after': '3600' } });
  const first = await store.send({ apiKey, ...mail });
  assert.equal((await deliver(store)).status, 'queued');
  assert.equal(await deliver(store), null, 'Retry-After is honoured');
  fake.sendReply = () => new Response('{}', { status: 400 });
  const second = await store.send({ apiKey, ...mail, subject: 'two' });
  assert.equal((await deliver(store)).status, 'bounced');
  assert.equal(await statusOf(store, apiKey, second.id), 'bounced');
  assert.deepEqual(await store.listSuppressions({ apiKey }), []);
});

both(test, 'an unknown outcome is never sent again', async (t, start) => {
  const { fake, store, apiKey } = await sending(start);
  for (const reply of [() => new Response('', { status: 500 }), () => { throw new TypeError('socket closed'); }]) {
    fake.sendReply = reply;
    await store.send({ apiKey, ...mail, subject: `s${fake.sent.length}` });
    assert.equal((await deliver(store)).status, 'delivery_uncertain');
    assert.equal(await deliver(store), null);
  }
  assert.equal(fake.sent.length, 2);
});

both(test, 'a removed or changed account never falls back to another route', async (t, start) => {
  const smtp = await sink(t);
  const { fake, env, store, apiKey } = await sending(start, { smtpTransport: { host: '127.0.0.1', port: smtp.port, secure: false, retryDelayMs: 0 } });
  const { id } = await store.send({ apiKey, ...mail });
  const [connection] = await store.listConnections({ apiKey });
  await store.removeConnection({ apiKey, id: connection.id });
  assert.equal((await deliver(store)).status, 'bounced');
  assert.equal(await statusOf(store, apiKey, id), 'bounced');
  assert.deepEqual([fake.sent.length, smtp.received.length], [0, 0]);
});

both(test, 'reconnecting keeps queued mail deliverable', async (t, start) => {
  const { fake, store, apiKey } = await sending(start);
  await store.send({ apiKey, ...mail });
  await connect(store, apiKey);
  assert.equal((await deliver(store)).status, 'accepted_by_smtp');
  assert.equal(fake.sent.length, 1);
});

both(test, 'drafts from a connected account go out the same way, other mail is still captured', async (t, start, backend) => {
  const { fake, env, store, apiKey } = await sending(start);
  const draft = await store.saveDraft({ apiKey, ...mail });
  await store.sendDraft({ apiKey, id: draft.id });
  await deliver(store);
  assert.equal(fake.sent.length, 1);
  const local = await store.send({ apiKey, ...mail, from: 'from@a.test', to: ['x@a.test'] });
  if (backend === 'postgres') await deliver(store); else assert.equal((await deliver(store)).status, 'captured_local');
  assert.equal(fake.sent.length, 1);
});

both(test, 'turning providerSending off holds queued mail even with SMTP configured', async (t, start) => {
  const smtp = await sink(t);
  const transport = { host: '127.0.0.1', port: smtp.port, secure: false, retryDelayMs: 0 };
  const { fake, env, store, apiKey } = await sending(start, { smtpTransport: transport });
  const { id } = await store.send({ apiKey, ...mail });
  const off = await env.reopen(options(fake, { smtpTransport: transport }));
  assert.equal((await off.deliverNext()).status, 'queued');
  assert.equal(await statusOf(off, apiKey, id), 'queued');
  assert.deepEqual([fake.sent.length, smtp.received.length], [0, 0]);
});
