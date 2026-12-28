// Re-audit helpers. Loopback only; no real DNS, no real mail.
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect, createServer } from 'node:net';
import { Postry } from '../../../src/index.js';

export const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
export const resolverFor = (txt) => ({ resolveTxt: async (name) => {
  if (!txt.has(name)) throw Object.assign(new Error('nx'), { code: 'ENODATA' });
  return [[txt.get(name)]];
} });
export const dns = (records) => ({
  resolveTxt: async (name) => {
    if (records[name]) return [[records[name]]];
    throw Object.assign(new Error('nx'), { code: 'ENODATA' });
  },
  resolveMx: async () => [], resolve4: async () => [], resolve6: async () => [],
});

export function account(mail, label) {
  const tenant = mail.createTenant({ name: label });
  const project = mail.createProject({ tenantId: tenant.id, name: label });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: label });
  return { tenant, project, key };
}

export async function prove(mail, key, domain, txt) {
  const created = await mail.createDomain({ apiKey: key.secret, domain });
  txt.set(created.verificationRecord.name, created.verificationRecord.value);
  await mail.verifyDomain({ apiKey: key.secret, domain });
}

export async function fixture(t, options = {}) {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-v2-'));
  const txt = new Map();
  const mail = await Postry.create({ dataDir, domainResolver: resolverFor(txt), ...options });
  t.after(async () => { await mail.close(); await rm(dataDir, { recursive: true, force: true }); });
  const a = account(mail, 'a');
  await prove(mail, a.key, 'a.test', txt);
  return { mail, dataDir, txt, ...a };
}

export const message = (apiKey, extra = {}) => ({ apiKey, from: 'x@a.test', to: ['r@remote.test'], subject: 's', text: 'body', ...extra });

// SMTP sink. mail/rcpt: reply lines; delayMs: before the final reply; dropAfterData: close without replying.
export async function sink(t, { mail = '250 ok', rcpt = '250 ok', delayMs = 0, dropAfterData = false } = {}) {
  const received = [];
  const sockets = new Set();
  const server = createServer((socket) => {
    sockets.add(socket);
    let buffer = '';
    let data = false;
    socket.on('error', () => {});
    socket.write('220 sink\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk;
      if (data) {
        if (!buffer.includes('\r\n.\r\n')) return;
        received.push(buffer);
        buffer = '';
        data = false;
        if (dropAfterData) return void socket.destroy();
        setTimeout(() => socket.write('250 stored\r\n'), typeof delayMs === 'function' ? delayMs() : delayMs);
        return;
      }
      let end;
      while ((end = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (line.startsWith('DATA')) { data = true; socket.write('354 go\r\n'); }
        else if (line.startsWith('MAIL')) socket.write(`${mail}\r\n`);
        else if (line.startsWith('RCPT')) socket.write(`${rcpt}\r\n`);
        else if (line.startsWith('QUIT')) socket.end('221 bye\r\n');
        else socket.write('250 ok\r\n');
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  return { port: server.address().port, received };
}

// Sends one message over SMTP and returns the server's final reply line.
export function deliver(port, { from = 's@evil.test', to = 'in@a.test', data, timeoutMs = 20_000 }) {
  return new Promise((resolve) => {
    const socket = connect(port, '127.0.0.1');
    const steps = ['EHLO probe.test\r\n', `MAIL FROM:<${from}>\r\n`, `RCPT TO:<${to}>\r\n`, 'DATA\r\n'];
    let buffer = '';
    let sent = false;
    const done = (value) => { clearTimeout(timer); socket.destroy(); resolve(value); };
    const timer = setTimeout(() => done('timeout'), timeoutMs);
    socket.on('error', () => done('socket-error'));
    socket.on('data', (chunk) => {
      buffer += chunk;
      let match;
      while ((match = buffer.match(/^(\d{3})([ -]).*\r\n/))) {
        buffer = buffer.slice(match[0].length);
        if (match[2] === '-') continue;
        const line = match[0].trim();
        if (sent) return done(line);
        if (match[1] === '354') { sent = true; socket.write(data); socket.write('\r\n.\r\n'); }
        else if (/^[45]/.test(line)) return done(line);
        else if (steps.length) socket.write(steps.shift());
      }
    });
  });
}
