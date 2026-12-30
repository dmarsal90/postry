// Runs inside a fresh directory where only the packed tarball and its real dependencies are installed.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { Postry } from 'postry';
import { PostryClient } from 'postry/client';

const step = (name) => console.log(`ok - ${name}`);
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const installed = realpathSync('node_modules/postry');
assert.equal(installed, `${process.cwd()}/node_modules/postry`);
for (const name of ['postgres-store', 'postgres-queue', 'client', 'dkim', 'webhook', 's3-object-store', 'providers']) await import(`postry/${name}`);
step('every export resolves from the installed package');

const quickstart = readFileSync('node_modules/postry/README.es.md', 'utf8').match(/## Inicio rápido\s+```js\n([\s\S]*?)```/)[1];
writeFileSync('quickstart.mjs', quickstart);
assert.match(execFileSync(process.execPath, ['quickstart.mjs'], { encoding: 'utf8' }), /captured_local/);
step('README quickstart, verbatim');

const cli = (...args) => execFileSync('npx', ['--no-install', 'postry', ...args], { encoding: 'utf8' });
assert.match(cli('version'), /0\.1\.0/);
assert.match(cli('doctor'), /"supported": true/);
cli('init', '--data-dir', './data', '--key-file', './init.key');
const cliKey = readFileSync('./init.key', 'utf8').trim();
step('CLI version, doctor and init');

const server = spawn('node_modules/.bin/postry', ['start', '--data-dir', './data', '--port', '3111', '--smtp-port', '2611'], { stdio: ['ignore', 'pipe', 'inherit'] });
try {
  await new Promise((resolve, reject) => {
    let out = '';
    server.stdout.on('data', (chunk) => { out += chunk; if (out.includes('SMTP receiver listening')) resolve(); });
    server.on('exit', () => reject(new Error(out)));
  });
  const client = new PostryClient({ baseUrl: 'http://127.0.0.1:3111', apiKey: cliKey });
  const dashboard = await fetch('http://127.0.0.1:3111/dashboard');
  assert.equal(dashboard.status, 200);
  const env = { ...process.env, POSTRY_API_URL: 'http://127.0.0.1:3111', POSTRY_API_KEY: cliKey };
  assert.match(execFileSync(process.execPath, ['node_modules/postry/examples/local-mailbox.mjs'], { encoding: 'utf8', env }), /demo-sender@local\.test/);
  step('CLI start, dashboard and packaged SDK example');

  const box = (await client.listMailboxes()).data[0];
  await new Promise((resolve, reject) => {
    const socket = connect(2611, '127.0.0.1');
    const lines = ['EHLO c.test', 'MAIL FROM:<peer@remote.test>', `RCPT TO:<${box.address}>`, 'DATA', 'From: peer@remote.test\r\nSubject: over smtp\r\n\r\nhello\r\n.', 'QUIT'];
    socket.on('data', (chunk) => {
      const reply = String(chunk);
      if (/^[45]/m.test(reply)) reject(new Error(reply));
      if (/^\d{3} /m.test(reply)) { const next = lines.shift(); if (next) socket.write(`${next}\r\n`); }
    });
    socket.on('close', resolve);
    socket.on('error', reject);
  });
  assert.ok((await client.listMailboxMessages(box.id)).data.some((row) => row.subject === 'over smtp'));
  step('SMTP receive into a mailbox');
} finally {
  server.kill('SIGTERM');
}

const received = [];
const sink = createServer((socket) => {
  let buffer = '';
  let data = false;
  socket.write('220 sink\r\n');
  socket.on('data', (chunk) => {
    buffer += chunk;
    if (data) {
      if (!buffer.includes('\r\n.\r\n')) return;
      received.push(buffer); buffer = ''; data = false;
      return void socket.write('250 stored\r\n');
    }
    for (let end; (end = buffer.indexOf('\r\n')) >= 0;) {
      const line = buffer.slice(0, end); buffer = buffer.slice(end + 2);
      if (line === 'DATA') { data = true; socket.write('354 go\r\n'); } else if (line === 'QUIT') socket.end('221 bye\r\n'); else socket.write('250 ok\r\n');
    }
  });
});
await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
const txt = new Map();
const mail = await Postry.create({ dataDir: './send-data', smtpTransport: { host: '127.0.0.1', port: sink.address().port },
  domainResolver: { resolveTxt: async (name) => [[txt.get(name)]] } });
const tenant = mail.createTenant({ name: 't' });
const project = mail.createProject({ tenantId: tenant.id, name: 'p' });
const apiKey = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'k' }).secret;
const domain = mail.createDomain({ apiKey, domain: 'a.test' });
txt.set(domain.verificationRecord.name, domain.verificationRecord.value);
await mail.verifyDomain({ apiKey, domain: 'a.test' });
mail.send({ apiKey, from: 'x@a.test', to: ['r@remote.test'], subject: 'outbound', text: 'hello' });
mail.startWorker({ pollIntervalMs: 50 });
for (let n = 0; n < 100 && !received.length; n += 1) await wait(50);
assert.match(received[0], /Subject: outbound/);
step('SMTP send to a local peer through the worker');
await mail.close();
sink.close();
console.log('clean install: all checks passed');
