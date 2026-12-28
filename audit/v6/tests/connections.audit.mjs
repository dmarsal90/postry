// Phase D, delivery 1: provider connections with OAuth2 + PKCE, against a simulated provider.
import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { both } from '../../v5/tests/helpers.mjs';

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
