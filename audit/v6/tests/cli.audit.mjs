// Phase F, delivery 3: the command line.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { loadConfig } from '../../../bin/config.js';
import { controlPath } from '../../../bin/control.js';
import { message, sink } from '../../v2/tests/helpers.mjs';
import { Postry } from '../../../src/index.js';
import { LocalBlobStore } from '../../../src/attachments.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { discard } from '../../../test/scratch.js';

const bin = fileURLToPath(new URL('../../../bin/postry.js', import.meta.url));

function workspace(t) {
  const dir = mkdtempSync(join(tmpdir(), 'pcli-'));
  discard(dir);
  return dir;
}

const run = (args, env = {}) => new Promise((resolve) => execFile(process.execPath, [bin, ...args], { env: { ...process.env, ...env }, timeout: 30_000 },
  (error, stdout, stderr) => resolve({ code: error ? error.code : 0, stdout, stderr })));

const ok = async (args, env) => {
  const result = await run(args, env);
  assert.equal(result.code, 0, result.stderr);
  return result.stdout;
};

async function initialized(data) {
  const file = `${data}.key`;
  const output = await ok(['init', '--data-dir', data, '--key-file', file]);
  const key = readFileSync(file, 'utf8').trim();
  assert.ok(key && !output.includes(key));
  return key;
}

async function started(t, args) {
  const child = spawn(process.execPath, [bin, 'start', ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => child.kill('SIGKILL'));
  const exited = new Promise((resolve) => child.once('exit', resolve));
  let output = '';
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (chunk) => { output += chunk; if (output.includes('Outgoing mail')) resolve(); });
    child.stderr.on('data', (chunk) => { output += chunk; });
    child.once('exit', () => reject(new Error(output)));
  });
  return { child, exited, output, port: Number(/API listening at http:\/\/[\d.]+:(\d+)/.exec(output)[1]) };
}

test('the configuration file is read strictly and secrets come from outside it', (t) => {
  const dir = workspace(t);
  const load = (value, env) => { writeFileSync(join(dir, 'c.json'), JSON.stringify(value)); return loadConfig(join(dir, 'c.json'), env ?? {}); };
  assert.equal(loadConfig(undefined, {}).smtpTransport, null);
  const relay = { mode: 'relay', host: 'smtp.example.test', username: 'u', passwordEnv: 'RELAY_PASSWORD' };
  assert.deepEqual(load({ delivery: relay }, { RELAY_PASSWORD: 'p' }).smtpTransport,
    { host: 'smtp.example.test', port: 587, secure: 'required-starttls', auth: { username: 'u', password: 'p' } });
  assert.deepEqual(load({ delivery: { mode: 'direct', name: 'mail.example.test' } }).smtpTransport, { direct: true, helo: 'mail.example.test' });
  for (const [value, expected] of [
    [{ smtpTransport: {} }, /unknown key/], [{ delivery: { mode: 'capture', host: 'x' } }, /does not apply/], [{ delivery: { mode: 'send' } }, /mode/],
    [{ delivery: { mode: 'direct' } }, /delivery.name/], [{ delivery: relay }, /passwordEnv is not set/], [{ delivery: { ...relay, password: 'p' } }, /unknown key/],
    [{ delivery: { mode: 'relay', host: 'x', secure: false } }, /secure/], [{ api: { port: 70000 } }, /port/], [[], /object/],
  ]) assert.throws(() => load(value), expected);
  // Messages never quote what was written, in case it was the secret itself.
  assert.throws(() => load({ delivery: { ...relay, passwordEnv: 'hunter2secret' } }), (error) => !error.message.includes('hunter2secret'));
  writeFileSync(join(dir, 'c.json'), '{"delivery": hunter2secret}');
  assert.throws(() => loadConfig(join(dir, 'c.json'), {}), (error) => /not valid JSON/.test(error.message) && !error.message.includes('hunter2'));
  assert.throws(() => load({ delivery: { ...relay, secure: 'starttls' } }, { RELAY_PASSWORD: 'p' }), /required-starttls when a password/);
});

test('start sends through the configured relay, and health and stop reach it', async (t) => {
  const dir = workspace(t);
  const data = join(dir, 'data');
  const next = await sink(t);
  const key = await initialized(data);
  // .test addresses never leave local capture, so sending needs a domain verified as DNS verification would leave it.
  await ok(['domains', 'add', 'app.example.com', '--data-dir', data], { POSTRY_API_KEY: key });
  const db = new DatabaseSync(join(data, 'postry.sqlite'));
  db.prepare('UPDATE verified_domains SET verified_at=?').run(new Date().toISOString());
  db.close();
  const config = join(dir, 'postry.json');
  writeFileSync(config, JSON.stringify({ dataDir: 'data', api: { port: 0 }, smtp: { port: 0 }, delivery: { mode: 'relay', host: '127.0.0.1', port: next.port, secure: 'starttls' } }));
  assert.equal(JSON.parse(await ok(['config', 'validate', '--config', config])).delivery, 'relay');

  const server = await started(t, ['--config', config]);
  assert.match((await run(['start', '--config', config])).stderr, /already running/);
  assert.equal(JSON.parse(await ok(['health', '--port', String(server.port)])).status, 'ready');
  const response = await fetch(`http://127.0.0.1:${server.port}/api/v1/messages`, { method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', 'idempotency-key': 'cli-1' },
    body: JSON.stringify({ from: 'app@app.example.com', to: ['you@remote.test'], subject: 'from the cli', text: 'hello' }) });
  assert.equal(response.status, 202);
  for (const started = Date.now(); !next.received.length && Date.now() - started < 10_000;) await new Promise((resolve) => setTimeout(resolve, 50));
  assert.match(next.received[0] ?? '', /from the cli/);

  await ok(['stop', '--data-dir', data]);
  assert.equal(await server.exited, 0);
  assert.match((await run(['stop', '--data-dir', data])).stderr, /not running/);
  const unreachable = await run(['health', '--port', String(server.port)]);
  assert.deepEqual([unreachable.code, JSON.parse(unreachable.stdout).status], [1, 'unreachable']);
});

test('a socket left by a killed process does not block the next start', async (t) => {
  const data = join(workspace(t), 'data');
  const args = ['--data-dir', data, '--port', '0', '--smtp-port', '0'];
  const first = await started(t, args);
  assert.match(first.output, /captured, not sent/);
  first.child.kill('SIGKILL');
  await first.exited;
  const second = await started(t, args);
  if (process.platform !== 'win32') assert.equal(statSync(join(data, 'postry.sock')).mode & 0o077, 0);
  // A client that connects and says nothing does not keep a stopped server alive.
  const idle = connect(controlPath(data)).on('error', () => {});
  t.after(() => idle.destroy());
  await new Promise((resolve, reject) => idle.once('connect', resolve).once('error', reject));
  await ok(['stop', '--data-dir', data]);
  assert.equal(await second.exited, 0);
});

test('operator commands work on an existing database and never create one', async (t) => {
  const dir = workspace(t);
  const data = join(dir, 'data');
  const env = { POSTRY_API_KEY: await initialized(data) };
  const at = ['--data-dir', data];
  assert.match(await ok(['migrate', ...at]), /up to date/);
  await ok(['domains', 'add', 'app.example.com', ...at], env);
  assert.equal(JSON.parse(await ok(['domains', 'list', ...at], env))[0].domain, 'app.example.com');
  await ok(['mailboxes', 'add', 'inbox@local.test', ...at], env);
  assert.equal(JSON.parse(await ok(['mailboxes', 'list', ...at], env))[0].address, 'inbox@local.test');
  assert.deepEqual(typeof JSON.parse(await ok(['queue', ...at], env)), 'object');
  assert.match((await run(['queue', ...at], { POSTRY_API_KEY: '' })).stderr, /POSTRY_API_KEY/);

  const copy = join(dir, 'copy.sqlite');
  const { sha256 } = JSON.parse(await ok(['backup', '--out', copy, ...at]));
  const restored = join(dir, 'restored');
  assert.match((await run(['restore', '--from', copy, '--sha256', '0'.repeat(64), '--data-dir', restored])).stderr, /checksum/);
  await ok(['restore', '--from', copy, '--sha256', sha256, '--data-dir', restored]);
  assert.equal(JSON.parse(await ok(['mailboxes', 'list', '--data-dir', restored], env)).length, 1);
  assert.notEqual((await run(['restore', '--from', copy, '--data-dir', restored])).code, 0);

  const empty = join(dir, 'empty');
  assert.match((await run(['backup', '--out', join(dir, 'no.sqlite'), '--data-dir', empty])).stderr, /no Postry database/);
  assert.ok(!existsSync(empty));
  assert.equal((await run(['unknown'])).code, 1);
  assert.match((await run(['start', '--no-such-flag', '1'])).stderr, /no-such-flag/);
});

test('a new key goes only to a new private file, and nothing changes without one', async (t) => {
  const dir = workspace(t);
  const data = join(dir, 'data');
  const at = ['--data-dir', data];
  assert.match((await run(['init', ...at])).stderr, /--key-file/);
  assert.ok(!existsSync(data));
  const first = await initialized(data);
  const env = { POSTRY_API_KEY: first };
  if (process.platform !== 'win32') assert.equal(statSync(`${data}.key`).mode & 0o777, 0o600);
  // A second init fails and leaves no key file behind.
  const again = join(dir, 'again.key');
  assert.notEqual((await run(['init', ...at, '--key-file', again])).code, 0);
  assert.ok(!existsSync(again));

  const db = new DatabaseSync(join(data, 'postry.sqlite'));
  const { id, project_id: project } = db.prepare('SELECT id, project_id FROM api_keys').get();
  db.close();
  const rotate = ['key', 'rotate', '--project', project, '--key-id', id, ...at];
  // Neither a missing path nor an existing file costs the key being rotated.
  assert.match((await run(rotate)).stderr, /--key-file/);
  assert.match((await run([...rotate, '--key-file', `${data}.key`])).stderr, /EEXIST/);
  assert.equal(readFileSync(`${data}.key`, 'utf8').trim(), first);
  await ok(['queue', ...at], env);
  const next = join(dir, 'next.key');
  const output = await ok([...rotate, '--key-file', next]);
  const second = readFileSync(next, 'utf8').trim();
  assert.ok(second !== first && !output.includes(second));
  await ok(['queue', ...at], { POSTRY_API_KEY: second });
  assert.match((await run(['queue', ...at], env)).stderr, /unauthorized/);
});

test('purge removes only what is older than the days given, attachments included', async (t) => {
  const data = join(workspace(t), 'data');
  const env = { POSTRY_API_KEY: await initialized(data) };
  const at = ['--data-dir', data];
  const mail = await Postry.create({ dataDir: data });
  const send = () => mail.send(message(env.POSTRY_API_KEY, { from: 'x@local.test', attachments: [{ filename: 'a.txt', contentType: 'text/plain', content: Buffer.from('a') }] }));
  const old = await send();
  const recent = await send();
  await mail.processNext();
  await mail.processNext();
  await mail.close();
  const db = new DatabaseSync(join(data, 'postry.sqlite'));
  db.prepare('UPDATE messages SET created_at=? WHERE id=?').run(new Date(Date.now() - 40 * 86_400_000).toISOString(), old.id);
  db.close();
  const stored = () => readdirSync(join(data, 'attachments'), { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile()).length;
  assert.equal(stored(), 2);

  for (const days of [[], ['--older-than-days', '0'], ['--older-than-days', '-1'], ['--older-than-days', '1.5'], ['--older-than-days=30d']]) {
    assert.notEqual((await run(['purge', ...days, ...at], env)).code, 0, days.join(' '));
  }
  assert.match((await run(['purge', '--older-than-days', '30', ...at], { POSTRY_API_KEY: '' })).stderr, /POSTRY_API_KEY/);
  assert.equal(stored(), 2);

  assert.equal(JSON.parse(await ok(['purge', '--older-than-days', '30', ...at], env)).messages, 1);
  assert.equal(stored(), 1);
  const after = await Postry.create({ dataDir: data });
  t.after(() => after.close());
  await assert.rejects(async () => after.getMessage({ apiKey: env.POSTRY_API_KEY, id: old.id }), /not found/i);
  assert.equal((await after.getMessage({ apiKey: env.POSTRY_API_KEY, id: recent.id })).id, recent.id);
});

const postgres = process.env.POSTRY_TEST_POSTGRES_URL;
test('the same commands run against PostgreSQL', { skip: postgres ? false : 'no PostgreSQL' }, async (t) => {
  const env = { POSTRY_DATABASE_URL: postgres };
  const data = join(workspace(t), 'data');
  const at = ['--backend', 'postgres', '--data-dir', data];
  assert.match(await ok(['migrate', ...at], env), /up to date/);
  assert.match((await run(['backup', '--out', join(data, 'x'), ...at], env)).stderr, /pg_dump/);
  process.env.POSTRY_DATABASE_URL = postgres;
  t.after(() => delete process.env.POSTRY_DATABASE_URL);
  const server = await started(t, [...at, '--port', '0', '--smtp-port', '0']);
  assert.equal(JSON.parse(await ok(['health', '--port', String(server.port)])).status, 'ready');
  await ok(['stop', ...at], env);
  assert.equal(await server.exited, 0);
});

test('postgres: purge refuses to orphan attachments it cannot delete', { skip: postgres ? false : 'no PostgreSQL' }, async (t) => {
  const store = new PostgresStore({ connectionString: postgres, attachmentStore: new LocalBlobStore(join(workspace(t), 'blobs')) });
  t.after(() => store.close());
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  await store.pool.query('TRUNCATE postry_mailbox_addresses, postry_smtp_rate_limits');
  const tenant = await store.createTenant({ name: 'purge' });
  const project = await store.createProject({ tenantId: tenant.id, name: 'purge' });
  const { secret } = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'purge' });
  await store.createDomain({ apiKey: secret, domain: 'a.test' });
  await store.pool.query('UPDATE postry_verified_domains SET verified_at=now()');
  await store.send(message(secret, { attachments: [{ filename: 'a.txt', contentType: 'text/plain', content: Buffer.from('a') }] }));
  await store.pool.query("UPDATE postry_messages SET status='captured_local', created_at=now() - interval '40 days'");

  const result = await run(['purge', '--older-than-days', '30', '--backend', 'postgres'], { POSTRY_DATABASE_URL: postgres, POSTRY_API_KEY: secret });
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /attachmentStore/);
  assert.equal((await store.pool.query('SELECT count(*)::int AS n FROM postry_messages')).rows[0].n, 1);
});
