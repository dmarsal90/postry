// Phase E, delivery 4: users, roles and tokens limited to their own mailboxes. Loopback only.
import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { deliver } from '../../v2/tests/helpers.mjs';
import { both } from '../../v5/tests/helpers.mjs';
import { PostryClient } from '../../../src/client.js';
import { discard } from '../../../test/scratch.js';

const PASSWORD = 'correct horse battery';
const prefixOf = (backend) => (backend === 'postgres' ? 'postry_' : '');
const call = async (operation) => operation();
const refused = (operation) => assert.rejects(call(operation), (error) => [400, 401, 403, 404].includes(error.statusCode));

async function setup(start, backend) {
  const env = await start();
  const { store, key } = env;
  const [{ tenant_id: tenantId, project_id: projectId }] = await env.query(`SELECT tenant_id,project_id FROM ${prefixOf(backend)}verified_domains WHERE domain='a.test'`);
  const mine = await store.createMailbox({ apiKey: key, address: 'mine@a.test' });
  const other = await store.createMailbox({ apiKey: key, address: 'boss@a.test' });
  await store.createAlias({ apiKey: key, mailboxId: mine.id, address: 'alias@a.test' });
  const smtp = await store.listenSmtp({ maxMessagesPerMinutePerIp: 1000 });
  for (const box of ['mine', 'boss']) {
    const data = ['From: bea@remote.test', `To: ${box}@a.test`, `Subject: for ${box}`, '', 'text'].join('\r\n');
    assert.match(await deliver(smtp.port, { from: 'bea@remote.test', to: [`${box}@a.test`], data }), /^250/);
  }
  const messageOf = async (box) => (await store.listMailboxMessages({ apiKey: key, mailboxId: box.id }))[0].id;
  const user = await store.createUser({ tenantId, email: 'Ana@Example.test', name: 'Ana', password: PASSWORD });
  const scope = { tenantId, projectId, userId: user.id };
  await store.setMembership({ ...scope, role: 'member' });
  await store.setMailboxAccess({ ...scope, mailboxIds: [mine.id] });
  const { token } = await store.createUserToken(scope);
  return { ...env, tenantId, projectId, mine, other, user, scope, token, own: await messageOf(mine), foreign: await messageOf(other) };
}

both(test, 'a member reads, answers and sends only from their own mailboxes', async (t, start, backend) => {
  const { store, key, token, mine, other, own, foreign } = await setup(start, backend);
  const apiKey = token;
  assert.deepEqual((await store.listMailboxes({ apiKey })).map((box) => box.address), ['mine@a.test']);
  assert.equal((await store.listMailboxMessages({ apiKey, mailboxId: mine.id })).length, 1);
  assert.equal((await store.listThreads({ apiKey, mailboxId: mine.id })).length, 1);
  assert.equal((await store.listFolders({ apiKey, mailboxId: mine.id }))[0].total, 1);
  assert.equal((await store.getInboundMessage({ apiKey, id: own })).subject, 'for mine');
  assert.equal((await store.updateInboundMessage({ apiKey, id: own, read: true })).read, true);
  assert.deepEqual(await store.listAttachments({ apiKey, id: own }), []);
  const mail = { apiKey, to: ['z@remote.test'], subject: 's', text: 't' };
  assert.equal((await store.send({ ...mail, from: 'alias@a.test' })).duplicate, false);
  assert.equal((await store.replyToMessage({ apiKey, id: own, text: 'ok' })).duplicate, false);
  assert.equal((await store.forwardMessage({ apiKey, id: own, to: ['z@remote.test'] })).duplicate, false);

  for (const operation of [
    () => store.listMailboxMessages({ apiKey, mailboxId: other.id }), () => store.listFolders({ apiKey, mailboxId: other.id }),
    () => store.listThreads({ apiKey, mailboxId: other.id }), () => store.getInboundMessage({ apiKey, id: foreign }),
    () => store.updateInboundMessage({ apiKey, id: foreign, read: true }), () => store.listAttachments({ apiKey, id: foreign }),
    () => store.getAttachment({ apiKey, id: foreign, index: 0 }), () => store.replyToMessage({ apiKey, id: foreign, text: 'x' }),
    () => store.forwardMessage({ apiKey, id: foreign, to: ['z@remote.test'] }), () => store.replyToMessage({ apiKey, id: own, text: 'x', from: 'boss@a.test' }),
    () => store.send({ ...mail, from: 'boss@a.test' }), () => store.send({ ...mail, from: 'anyone@a.test' }),
  ]) await refused(operation);

  // The same idempotency key used by someone else is a different key.
  const theirs = await store.send({ ...mail, apiKey: key, from: 'alias@a.test', subject: 'other', idempotencyKey: 'k' });
  const member = await store.send({ ...mail, from: 'alias@a.test', idempotencyKey: 'k' });
  assert.deepEqual([member.duplicate, member.id === theirs.id], [false, false]);
});

both(test, 'every other operation refuses a member', async (t, start, backend) => {
  const { store, token, mine, own, tenantId, projectId } = await setup(start, backend);
  const allowed = new Set(['listMailboxes', 'listMailboxMessages', 'listThreads', 'listFolders', 'getInboundMessage', 'updateInboundMessage',
    'listAttachments', 'getAttachment', 'replyToMessage', 'forwardMessage', 'send', 'signOut']);
  // Operations that take no key belong to whoever holds the library itself.
  const source = Object.getOwnPropertyNames(Object.getPrototypeOf(store)).filter((name) => !allowed.has(name) && name !== 'constructor');
  const input = { apiKey: token, id: own, mailboxId: mine.id, tenantId, projectId, domain: 'a.test', address: 'x@a.test', name: 'x', subject: 's', text: 't', from: 'mine@a.test', to: ['z@remote.test'], keyId: 'x', url: 'https://x.test', password: PASSWORD };
  const keyed = ['createDomain', 'verifyDomain', 'listDomains', 'deleteDomain', 'createMailbox', 'deleteMailbox', 'createAlias', 'deleteAlias', 'saveDraft', 'getDraft', 'listDrafts', 'deleteDraft', 'sendDraft',
    'getMessage', 'listMessages', 'cancel', 'replay', 'resolveDelivery', 'listEvents', 'saveTemplate', 'listTemplates', 'getTemplate', 'deleteTemplate', 'listTemplateVersions', 'renderTemplate',
    'addSuppression', 'listSuppressions', 'removeSuppression', 'createRule', 'listRules', 'deleteRule', 'setDomainRouting', 'listDomainRouting', 'releaseMessage', 'listAuditEvents',
    'createForwarding', 'confirmForwarding', 'listForwardings', 'deleteForwarding',
    'listKeys', 'issueKey', 'rotateKey', 'revokeKey', 'listDeliveries', 'metrics',
    'listConnections', 'startConnection', 'completeConnection', 'addSmtpConnection', 'addImapConnection', 'syncConnection', 'verifyConnection', 'removeConnection', 'purge', 'diagnoseDomain'];
  const present = keyed.filter((method) => source.includes(method));
  assert.ok(present.length > 30, `only ${present.length} operations were found`);
  const other = [];
  for (const method of present) {
    const status = await call(() => store[method](input)).then(() => 'ran', (error) => error.statusCode ?? error.message);
    if (status !== 403) other.push(`${method}: ${status}`);
  }
  assert.deepEqual(other, []);
  const server = await store.listen({ maxAuthFailuresPerMinute: 0 });
  const spec = readFileSync(new URL('../../../docs/openapi.yaml', import.meta.url), 'utf8');
  const open = /^\/api\/v1\/(health|ready|sessions|mailboxes$|mailboxes\/[^/]+\/(messages|folders|threads)$|inbound\/[^/]+(\/(reply|forward))?$|messages\/[^/]+\/attachments)/;
  let path = '';
  let checked = 0;
  for (const line of spec.split('\n')) {
    if (/^  \/\S+:$/.test(line)) path = line.trim().slice(0, -1);
    const method = /^    (get|post|patch|put|delete):$/.exec(line)?.[1]?.toUpperCase();
    if (!method || !path.startsWith('/api/v1/')) continue;
    if (open.test(path) && !(method === 'POST' && path === '/api/v1/mailboxes')) continue;
    if (method === 'POST' && path === '/api/v1/messages') continue;
    const response = await fetch(`http://127.0.0.1:${server.port}${path.replace(/\{[^}]+\}/g, own)}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: method === 'GET' ? undefined : JSON.stringify({ ...input, apiKey: undefined }) });
    assert.ok([400, 401, 403, 404].includes(response.status), `${method} ${path} answered ${response.status}`);
    checked += 1;
  }
  assert.ok(checked > 25, `only ${checked} routes were checked`);
});

both(test, 'taking access away is immediate and an administrator sees the whole project', async (t, start, backend) => {
  const { store, token, mine, other, scope, tenantId, user } = await setup(start, backend);
  const apiKey = token;
  await store.setMailboxAccess({ ...scope, mailboxIds: [] });
  assert.deepEqual(await store.listMailboxes({ apiKey }), []);
  await refused(() => store.send({ apiKey, from: 'mine@a.test', to: ['z@remote.test'], subject: 's', text: 't' }));
  await refused(() => store.listMailboxMessages({ apiKey, mailboxId: mine.id }));
  await store.setMembership({ ...scope, role: 'admin' });
  assert.equal((await store.listMailboxes({ apiKey })).length, 2);
  assert.equal((await store.listMailboxMessages({ apiKey, mailboxId: other.id })).length, 1);
  assert.ok((await store.listAuditEvents({ apiKey })).some((event) => event.keyId === `user:${user.id}` && event.outcome !== 'ok'));
  await store.setMembership({ ...scope, role: null });
  await assert.rejects(call(() => store.listMailboxes({ apiKey })), (error) => error.statusCode === 401);
  await store.setMembership({ ...scope, role: 'member' });
  await assert.rejects(call(() => store.listMailboxes({ apiKey })), (error) => error.statusCode === 401);
  const again = (await store.createUserToken(scope)).token;
  await store.revokeUserTokens({ tenantId, userId: user.id });
  await assert.rejects(call(() => store.listMailboxes({ apiKey: again })), (error) => error.statusCode === 401);
  const last = (await store.createUserToken(scope)).token;
  await store.deleteUser({ tenantId, userId: user.id });
  await assert.rejects(call(() => store.listMailboxes({ apiKey: last })), (error) => error.statusCode === 401);
  await refused(() => store.createUserToken(scope));
});

both(test, 'signing in checks the password, limits guesses and upgrades old hashes', async (t, start, backend) => {
  const env = await setup(start, backend);
  const { store, key, projectId, tenantId, user, scope } = env;
  const credentials = { projectId, email: 'ana@example.test', password: PASSWORD };
  const [{ password_hash: stored }] = await env.query(`SELECT password_hash FROM ${prefixOf(backend)}users`);
  assert.match(stored, typeof (await import('node:crypto')).argon2 === 'function' ? /^argon2id\$19456\$2\$1\$/ : /^scrypt\$131072\$8\$1\$/);
  const session = await store.signIn(credentials);
  assert.equal(session.role, 'member');
  assert.equal((await store.listMailboxes({ apiKey: session.token })).length, 1);
  await store.signOut({ apiKey: session.token });
  await assert.rejects(call(() => store.listMailboxes({ apiKey: session.token })), (error) => error.statusCode === 401);
  await assert.rejects(call(() => store.signOut({ apiKey: key })), (error) => error.statusCode === 401);

  // A hash made with other settings still signs in and is replaced.
  const { scryptSync } = await import('node:crypto');
  const salt = Buffer.alloc(16, 7);
  const weak = `scrypt$16384$8$1$${salt.toString('base64')}$${scryptSync(PASSWORD, salt, 32, { N: 16384, r: 8, p: 1 }).toString('base64')}`;
  await env.query(`UPDATE ${prefixOf(backend)}users SET password_hash='${weak}' ${backend === 'postgres' ? '' : 'RETURNING id'}`);
  await store.signIn(credentials);
  const [{ password_hash: upgraded }] = await env.query(`SELECT password_hash FROM ${prefixOf(backend)}users`);
  assert.notEqual(upgraded, weak);

  for (const wrong of [{ password: 'wrong wrong wrong' }, { email: 'nobody@example.test' }, { projectId: 'nope' }]) {
    await assert.rejects(call(() => store.signIn({ ...credentials, ...wrong })), /email or password is wrong/);
  }
  for (let attempt = 0; attempt < 9; attempt += 1) await assert.rejects(call(() => store.signIn({ ...credentials, password: 'wrong wrong wrong' })));
  await assert.rejects(call(() => store.signIn(credentials)), (error) => error.statusCode === 429);
  const events = await store.listAuditEvents({ apiKey: key });
  assert.ok(events.some((event) => event.action === 'signIn' && event.outcome === 'denied'));
  assert.ok(!JSON.stringify(events).includes(PASSWORD));

  await store.setPassword({ tenantId, userId: user.id, password: null });
  await refused(() => store.createUser({ tenantId, email: 'ana@example.test', name: 'Twin' }).then(() => { throw Object.assign(new Error('x'), { statusCode: 200 }); }).catch((error) => { if (error.statusCode !== 409) throw error; throw Object.assign(error, { statusCode: 400 }); }));
  await assert.rejects(call(() => store.createUser({ tenantId, email: 'b@example.test', name: 'B', password: 'short' })), /12 to 200/);
  await assert.rejects(call(() => store.setMembership({ ...scope, projectId: 'nope', role: 'member' })), /project not found/);
  await assert.rejects(call(() => store.setMailboxAccess({ ...scope, mailboxIds: ['nope'] })), /mailbox not found/);
});

both(test, 'a password changed during a sign-in leaves no session behind', async (t, start, backend) => {
  const { store, projectId, tenantId, user } = await setup(start, backend);
  const pending = call(() => store.signIn({ projectId, email: 'ana@example.test', password: PASSWORD }));
  const rejected = assert.rejects(pending, /email or password is wrong/);
  await store.setPassword({ tenantId, userId: user.id, password: null });
  await rejected;
});

both(test, 'a session opens and closes over HTTP', async (t, start, backend) => {
  const { store, projectId } = await setup(start, backend);
  const server = await store.listen();
  const options = { baseUrl: `http://127.0.0.1:${server.port}` };
  const session = await PostryClient.signIn(options, { projectId, email: 'ana@example.test', password: PASSWORD });
  const client = new PostryClient({ ...options, apiKey: session.token });
  assert.equal((await client.listMailboxes()).data.length, 1);
  await client.signOut();
  await assert.rejects(client.listMailboxes(), /unauthorized|401/i);
  await assert.rejects(PostryClient.signIn(options, { projectId, email: 'ana@example.test', password: 'wrong wrong wrong' }), /wrong|401/i);
});

test('the user tables are added to an existing database', async (t) => {
  const { mkdtemp, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { Postry } = await import('../../../src/index.js');
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-up4-'));
  discard(dataDir);
  let engine = await Postry.create({ dataDir });
  const tenant = engine.createTenant({ name: 'a' });
  engine.db.exec('DROP TABLE user_tokens; DROP TABLE mailbox_grants; DROP TABLE memberships; DROP TABLE users; DELETE FROM schema_migrations WHERE version=17');
  await engine.close();
  engine = await Postry.create({ dataDir });
  t.after(() => engine.close());
  assert.deepEqual(engine.listUsers({ tenantId: tenant.id }), []);
});
