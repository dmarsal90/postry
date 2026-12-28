// V3: bounded, seeded fuzzing of everything that parses attacker-controlled bytes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { verifyDkim } from '../../../src/dkim.js';
import { parseDeliveryStatusReport } from '../../../src/dsn.js';
import { evaluateSpf, evaluateDmarc } from '../../../src/domain-auth.js';
import { sendSmtp } from '../../../src/smtp-transport.js';
import { normalizeMailDomain } from '../../../src/domain-verification.js';
import { deliver, fixture } from '../../v2/tests/helpers.mjs';
import { raw } from '../../tests/helpers.mjs';

let seed = 0x5eed;
const random = (limit) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed % limit; };
const atoms = ['\r\n', '\n', '\r', ' ', '\t', ':', ';', '=', '.', '@', '<', '>', '"', '\\', '\0', 'é', 'From', 'DKIM-Signature', 'v=1', 'a=rsa-sha256',
  'h=from', 'b=', 'bh=', 'd=a.test', 's=x', 'c=relaxed/', 'multipart/report', 'report-type=delivery-status', 'Content-Type:', 'Action:', 'Final-Recipient:',
  'rfc822;', 'v=spf1', 'include:', 'redirect=', 'ip4:', 'ip6:', 'a', 'mx', '/', '-all', '%{', '250', '-', 'xn--', 'A'.repeat(70)];
const junk = (size = 40) => Array.from({ length: random(size) }, () => atoms[random(atoms.length)]).join('');
const timed = async (label, operation, limitMs = 1500) => {
  const started = performance.now();
  await operation();
  assert.ok(performance.now() - started < limitMs, `${label} took ${Math.round(performance.now() - started)} ms`);
};

test('DKIM and DSN parsing of random input neither throws nor stalls', async () => {
  const resolveTxt = async () => [[`v=DKIM1; p=${junk(8)}`]];
  for (let i = 0; i < 3000; i += 1) {
    const input = `${random(2) ? 'DKIM-Signature: v=1; a=rsa-sha256; d=a.test; s=x; h=from; bh=; b=' : ''}${junk(60)}\r\n\r\n${junk(20)}`;
    const result = await verifyDkim(input, { resolveTxt });
    assert.ok(['none', 'fail', 'temperror'].includes(result.status), `${result.status} for case ${i}`);
    parseDeliveryStatusReport(`Content-Type: multipart/report; report-type=delivery-status\r\n${input}`);
  }
});

test('DSN parsing stays linear on repetitive 1 MiB input', async () => {
  for (const [label, unit] of [['report marker', 'multipart/report'], ['spaces', ' '], ['blank lines', '\r\n'], ['fold', '\r\n '], ['action', 'Action:\r\n'],
    ['recipient', 'Final-Recipient: rfc822; a '], ['message id', 'Message-ID: <']]) {
    const body = unit.repeat(Math.floor((1024 * 1024) / unit.length));
    await timed(label, () => parseDeliveryStatusReport(`Content-Type: ${body}`));
    await timed(`${label} after marker`, () => parseDeliveryStatusReport(`Content-Type: multipart/report; report-type=delivery-status\r\nFinal-Recipient: rfc822;${body}x`));
  }
});

test('SPF, DMARC and domain normalization survive random records', async () => {
  for (let i = 0; i < 1500; i += 1) {
    const record = `v=spf1 ${junk(12)}`;
    const resolver = { resolveTxt: async (name) => [[name.startsWith('_dmarc.') ? `v=DMARC1; ${junk(12)}` : record]], resolve4: async () => ['192.0.2.1'], resolve6: async () => [], resolveMx: async () => [] };
    await timed('spf', async () => { assert.equal(typeof (await evaluateSpf({ ip: '192.0.2.9', mailFrom: 'a@a.test', resolver })).result, 'string'); });
    await timed('dmarc', () => evaluateDmarc({ fromDomain: 'a.test', envelopeDomain: 'a.test', spfResult: 'fail', resolver }));
    try { normalizeMailDomain(junk(10)); } catch (error) { assert.equal(error.statusCode, 400); }
  }
});

test('the SMTP client fails cleanly on random peer replies', async (t) => {
  let reply = '';
  const sockets = new Set();
  const server = createServer((socket) => { sockets.add(socket); socket.on('error', () => {}); socket.end(reply, 'latin1'); });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  for (let i = 0; i < 300; i += 1) {
    reply = `${['', '220 ok\r\n', '220 ok\r\n250 ok\r\n', '220-a\r\n'][random(4)]}${junk(20)}`;
    await assert.rejects(sendSmtp({ host: '127.0.0.1', port: server.address().port, sender: 'a@a.test', recipients: ['b@b.test'], message: 'x\r\n', timeoutMs: 500 }));
  }
});

test('the receiver keeps serving after garbage sessions', async (t) => {
  const { mail } = await fixture(t);
  const smtp = await mail.listenSmtp({ maxConnectionsPerIp: 100, maxMessagesPerMinutePerIp: 1000 });
  for (let i = 0; i < 60; i += 1) await raw(smtp.port, [`EHLO x\r\n`, `${junk(10)}\r\n`, `MAIL FROM:<${junk(5)}>\r\n`, `RCPT TO:<${junk(5)}>\r\n`], 10);
  assert.match(await raw(smtp.port, ['EHLO ok\r\n'], 50), /250/);
});

test('one hostile inbound message of nearly 1 MiB does not stall the engine', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp({ maxMessagesPerMinutePerIp: 1000 });
  const size = 900 * 1024;
  const fill = (unit) => unit.repeat(Math.floor(size / unit.length));
  const folded = (unit) => `${unit.repeat(800 / unit.length)}\r\n `.repeat(Math.floor(size / 803));
  const report = 'Content-Type: multipart/report; report-type=delivery-status\r\n';
  const cases = {
    'report marker': `Content-Type: ${folded('multipart/report ')}x\r\n\r\nx`,
    references: `References: ${folded('<')}x\r\n\r\nx`,
    'from angle brackets': `From: ${folded('<a@')}x\r\n\r\nx`,
    'from comments': `From: ${folded('(')}x\r\n\r\nx`,
    'encoded words': `Subject: ${folded('=?utf-8?q?')}x\r\n\r\nx`,
    'dsn fields': `${report}\r\n${fill('Final-Recipient: rfc822; a@b \t\r\n')}`,
    'many headers': `${fill('X: y\r\n')}\r\nx`,
    'mime boundaries': `Content-Type: multipart/mixed; boundary=b\r\n\r\n${fill('--b\r\n')}`,
    'html body': `Content-Type: text/html\r\n\r\n${fill('<div>')}`,
    'url body': `Content-Type: text/plain\r\n\r\n${fill('http://a.')}`,
  };
  for (const [label, data] of Object.entries(cases)) {
    const started = performance.now();
    let worst = 0;
    let last = performance.now();
    const beat = setInterval(() => { worst = Math.max(worst, performance.now() - last); last = performance.now(); }, 20);
    const reply = await deliver(smtp.port, { from: '', data });
    await new Promise((resolve) => setTimeout(resolve, 50));
    clearInterval(beat);
    t.diagnostic(`${label}: total ${Math.round(performance.now() - started)} ms, longest block ${Math.round(worst)} ms, reply ${reply.slice(0, 3)}`);
    assert.ok(worst < 2500, `${label} blocked the event loop for ${Math.round(worst)} ms`);
  }
});
