// Audit helpers. Loopback only; no real DNS, no real mail.
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect, createServer } from 'node:net';
import { Postry } from '../../src/index.js';

export async function fixture(t, options = {}) {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-audit-'));
  const txt = new Map();
  const domainResolver = { resolveTxt: async (name) => {
    if (!txt.has(name)) throw Object.assign(new Error('nx'), { code: 'ENODATA' });
    return [[txt.get(name)]];
  } };
  const mail = await Postry.create({ dataDir, domainResolver, ...options });
  t.after(async () => { await mail.close(); await rm(dataDir, { recursive: true, force: true }); });
  const accountData = account(mail);
  await verifyDomain(mail, accountData.key, 'a.test', txt);
  await verifyDomain(mail, accountData.key, 'local.test', txt);
  return { mail, dataDir, ...accountData, txt };
}

export async function verifyDomain(mail, key, domain, txt) {
  const created = mail.createDomain({ apiKey: key.secret, domain });
  txt.set(created.verificationRecord.name, created.verificationRecord.value);
  await mail.verifyDomain({ apiKey: key.secret, domain });
}

export function account(mail, label = 'a') {
  const tenant = mail.createTenant({ name: label });
  const project = mail.createProject({ tenantId: tenant.id, name: label });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: label });
  return { tenant, project, key };
}

export const dns = (txt) => ({
  resolveTxt: async (name) => {
    if (txt[name]) return [[txt[name]]];
    throw Object.assign(new Error('nx'), { code: 'ENODATA' });
  },
  resolveMx: async () => [], resolve4: async () => [], resolve6: async () => [],
});

// Writes each step after the previous server reply; returns the transcript.
export function raw(port, steps, settleMs = 400) {
  return new Promise((resolve, reject) => {
    const socket = connect(port, '127.0.0.1');
    let log = '';
    let timer;
    const next = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (steps.length) { socket.write(steps.shift()); next(); } else { socket.destroy(); resolve(log); }
      }, settleMs);
    };
    socket.on('data', (chunk) => { log += chunk; next(); });
    socket.on('error', reject);
  });
}

// Minimal scriptable SMTP sink. replies: { MAIL, RCPT, DATA } override; delayMs applies before the final 250.
export async function sink(t, { rcpt = '250 ok', delayMs = 0 } = {}) {
  const received = [];
  const server = createServer((socket) => {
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
        setTimeout(() => socket.write('250 stored\r\n'), delayMs);
        return;
      }
      let end;
      while ((end = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (line.startsWith('DATA')) { data = true; socket.write('354 go\r\n'); }
        else if (line.startsWith('RCPT')) socket.write(`${rcpt}\r\n`);
        else if (line.startsWith('QUIT')) socket.end('221 bye\r\n');
        else socket.write('250 ok\r\n');
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  return { port: server.address().port, received };
}
