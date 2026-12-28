import test from 'node:test';
import assert from 'node:assert/strict';
import { connect } from 'node:net';
import { deliver, fixture, message, sink, wait } from './helpers.mjs';

// Drives the real queue with a simulated wall clock until the message bounces.
async function retryWindowHours(t, { random }) {
  const smtp = await sink(t, { rcpt: '451 try later' });
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  t.mock.method(Math, 'random', () => random);
  mail.send(message(key.secret));
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const start = Date.now();
  let attempts = 0;
  for (let step = 0; step < 2000; step += 1) {
    const result = await mail.deliverNext();
    if (result) { attempts += 1; if (result.status === 'bounced') break; }
    t.mock.timers.tick(10 * 60 * 1000);
  }
  return { hours: (Date.now() - start) / 3_600_000, attempts };
}

for (const [label, random] of [['minimum jitter', 0], ['median jitter', 0.5]]) {
  test(`POSTRY-046 temporary failures are retried for at least 72 hours (${label})`, async (t) => {
    const { hours, attempts } = await retryWindowHours(t, { random });
    t.diagnostic(`bounced after ${hours.toFixed(1)} h and ${attempts} attempts`);
    assert.ok(hours >= 72, `permanent bounce after ${hours.toFixed(1)} h (${attempts} attempts)`);
  });
}

test('POSTRY-029 a lost reply after DATA is not blindly resent', async (t) => {
  const smtp = await sink(t, { dropAfterData: true });
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port, retryDelayMs: 0 } });
  mail.send(message(key.secret));
  for (let i = 0; i < 4; i += 1) await mail.deliverNext();
  assert.equal(smtp.received.length, 1, `${smtp.received.length} copies reached a peer that may have accepted each one`);
});

test('POSTRY-029 an accepted recipient is persisted before the next one is attempted', async (t) => {
  let replies = 0;
  const smtp = await sink(t, { delayMs: () => (replies++ === 0 ? 0 : 2000) });
  // Corrected: the sink is on loopback, which direct delivery only reaches when allowed.
  const transport = { direct: true, allowPrivateMx: true, port: smtp.port, timeoutMs: 8000, mxResolver: async () => [{ exchange: '127.0.0.1', priority: 1 }] };
  const { mail, key } = await fixture(t, { smtpTransport: transport });
  mail.send(message(key.secret, { to: ['r@a-first.test', 'r@b-second.test'] }));
  const running = mail.deliverNext();
  await wait(700);
  const recorded = mail.db.prepare("SELECT count(*) AS n FROM delivery_recipients WHERE status='accepted'").get().n;
  const onWire = smtp.received.length;
  await running;
  assert.equal(onWire, 2, 'precondition: first accepted, second in flight');
  assert.ok(recorded >= 1, 'first recipient accepted by the peer but not recorded; a crash now would resend it');
});

test('V2-011 a relay configuration rejection does not permanently bounce the queue', async (t) => {
  const smtp = await sink(t, { mail: '530 5.7.0 authentication required' });
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  mail.send(message(key.secret));
  const result = await mail.deliverNext();
  assert.notEqual(result.status, 'bounced', 'first 530 from the relay destroyed the message with no retry');
});

test('POSTRY-023 one client cannot take every SMTP connection slot', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp();
  const idle = Array.from({ length: 20 }, () => connect(smtp.port, '127.0.0.1').on('error', () => {}).resume());
  await wait(400);
  const reply = await deliver(smtp.port, { data: 'Subject: s\r\n\r\nx', timeoutMs: 5000 });
  idle.forEach((socket) => socket.destroy());
  assert.match(reply, /^250/, `legitimate sender got: ${reply}`);
});

test('POSTRY-023 one source is rate limited across transactions', async (t) => {
  const { mail, key } = await fixture(t);
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const smtp = await mail.listenSmtp();
  let accepted = 0;
  for (let i = 0; i < 300; i += 1) if (/^250/.test(await deliver(smtp.port, { data: 'Subject: s\r\n\r\nx' }))) accepted += 1;
  assert.ok(accepted < 300, `${accepted}/300 messages accepted back to back from one address`);
});

test('POSTRY-023 the outbound queue cap holds under a burst and survives restart', async (t) => {
  const { mail, dataDir, key } = await fixture(t, { queue: { maxPendingJobs: 5 } });
  let accepted = 0;
  for (let i = 0; i < 50; i += 1) { try { mail.send(message(key.secret)); accepted += 1; } catch {} }
  assert.equal(accepted, 5);
  await mail.close();
  const { Postry } = await import('../../../src/index.js');
  const again = await Postry.create({ dataDir, queue: { maxPendingJobs: 5 } });
  assert.throws(() => again.send(message(key.secret)), /full/);
  await again.close();
});

test('V2-013 a forged DSN from the internet does not change delivery state', async (t) => {
  const smtp = await sink(t);
  const { mail, key } = await fixture(t, { smtpTransport: { host: '127.0.0.1', port: smtp.port } });
  mail.createMailbox({ apiKey: key.secret, address: 'in@a.test' });
  const { id } = mail.send(message(key.secret));
  await mail.deliverNext();
  const receiver = await mail.listenSmtp();
  await deliver(receiver.port, { from: 'attacker@evil.test', data: ['Content-Type: multipart/report; report-type=delivery-status; boundary=b', '', '--b',
    'Content-Type: message/delivery-status', '', `Original-Envelope-Id: ${id}`, 'Final-Recipient: rfc822; r@remote.test', 'Action: failed', 'Status: 5.1.1', '--b--'].join('\r\n') });
  assert.equal(mail.db.prepare('SELECT status FROM messages WHERE id=?').get(id).status, 'accepted_by_smtp');
});
