// V3: outbound SMTP. Loopback sinks only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:net';
import { sendSmtp, sendDirectSmtp } from '../../../src/smtp-transport.js';

// replies: per-verb reply lines. afterData: reply line, or null to drop the connection.
async function peer(t, { greeting = '220 peer', ehlo = '250 ok', replies = {}, afterData = '250 stored' } = {}) {
  const seen = { commands: [], data: [], connections: 0 };
  const sockets = new Set();
  const server = createServer((socket) => {
    seen.connections += 1; sockets.add(socket);
    let buffer = ''; let data = false;
    socket.on('error', () => {});
    socket.write(`${greeting}\r\n`);
    socket.on('data', (chunk) => {
      buffer += chunk;
      for (;;) {
        if (data) {
          const end = buffer.indexOf('\r\n.\r\n');
          if (end < 0) return;
          seen.data.push(buffer.slice(0, end + 2)); buffer = buffer.slice(end + 5); data = false;
          if (afterData === null) return void socket.destroy();
          socket.write(`${afterData}\r\n`);
          continue;
        }
        const end = buffer.indexOf('\r\n');
        if (end < 0) return;
        const line = buffer.slice(0, end); buffer = buffer.slice(end + 2);
        seen.commands.push(line);
        const verb = line.split(' ')[0].toUpperCase();
        if (verb === 'DATA') { data = true; socket.write('354 go\r\n'); }
        else if (verb === 'EHLO') socket.write(`${ehlo}\r\n`);
        else if (verb === 'QUIT') socket.end('221 bye\r\n');
        else socket.write(`${replies[verb] ?? '250 ok'}\r\n`);
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  return { port: server.address().port, seen };
}

const send = (port, extra = {}) => sendSmtp({ host: '127.0.0.1', port, sender: 'a@a.test', recipients: ['b@b.test'], message: 'Subject: s\r\n\r\nx\r\n', timeoutMs: 1000, ...extra });
const failure = (promise) => promise.then(() => assert.fail('expected a failure'), (error) => error);

test('a definitive 5xx after DATA is a permanent rejection, not an uncertain delivery', async (t) => {
  const { port } = await peer(t, { afterData: '550 5.7.1 refused' });
  const error = await failure(send(port));
  assert.equal(Boolean(error.deliveryUncertain), false);
  assert.equal(error.retryable, false);
  assert.deepEqual(error.rejected, [{ recipient: 'b@b.test', code: 550 }]);
});

test('a definitive 4xx after DATA is retryable, not uncertain', async (t) => {
  const { port } = await peer(t, { afterData: '452 4.3.1 full' });
  const error = await failure(send(port));
  assert.equal(Boolean(error.deliveryUncertain), false);
  assert.equal(error.retryable, true);
});

test('a lost reply after DATA is uncertain', async (t) => {
  const { port } = await peer(t, { afterData: null });
  assert.equal((await failure(send(port))).deliveryUncertain, true);
});

test('an uncertain delivery is never retried on the next MX', async (t) => {
  const { port, seen } = await peer(t, { afterData: null });
  const error = await failure(sendDirectSmtp({ sender: 'a@a.test', recipient: 'b@b.test', message: 'x\r\n', port, timeoutMs: 1000, allowPrivateMx: true,
    mxResolver: async () => [{ exchange: '127.0.0.1', priority: 1 }, { exchange: '127.0.0.1', priority: 2 }] }));
  assert.equal(error.deliveryUncertain, true);
  assert.equal(seen.data.length, 1);
});

test('beforeData runs before the message leaves, and its failure prevents sending', async (t) => {
  const { port, seen } = await peer(t);
  await assert.rejects(send(port, { beforeData: async () => { throw new Error('cannot persist'); } }), /cannot persist/);
  assert.equal(seen.data.length, 0);
});

for (const [stage, options] of [['greeting', { greeting: '554 go away' }], ['EHLO', { ehlo: '502 nope' }]]) {
  test(`a 5xx at ${stage} does not permanently bounce`, async (t) => {
    const { port } = await peer(t, options);
    assert.notEqual((await failure(send(port))).retryable, false);
  });
}

for (const address of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '100.64.0.1', '::1', '0:0:0:0:0:0:0:1', '::ffff:169.254.169.254',
  '::ffff:7f00:1', '::ffff:a00:1', '64:ff9b::a00:1', 'fd00::1', 'fe80::1', '2002:7f00:1::1']) {
  test(`direct delivery blocks ${address} even with an injected resolver`, async () => {
    const error = await failure(sendDirectSmtp({ sender: 'a@a.test', recipient: 'b@b.test', message: 'x\r\n', timeoutMs: 300, port: 9,
      mxResolver: async () => [{ exchange: address, priority: 1 }] }));
    assert.equal(error.code, 'SMTP_PRIVATE_MX_BLOCKED');
  });
}

test('a blocked first MX does not prevent trying a public second MX', async () => {
  const error = await failure(sendDirectSmtp({ sender: 'a@a.test', recipient: 'b@b.test', message: 'x\r\n', timeoutMs: 300, port: 9,
    mxResolver: async () => [{ exchange: '10.0.0.1', priority: 1 }, { exchange: '192.88.99.1', priority: 2 }] }));
  assert.notEqual(error.code, 'SMTP_PRIVATE_MX_BLOCKED');
});

test('bare CR cannot smuggle a second end of data', async (t) => {
  const { port, seen } = await peer(t);
  await send(port, { message: 'Subject: s\r\n\r\nx\r.\rMAIL FROM:<evil@a.test>\r\n' });
  assert.equal(seen.data.length, 1);
  assert.doesNotMatch(seen.data[0], /\r(?!\n)/);
});

test('a message without a final newline still terminates DATA', async (t) => {
  const { port, seen } = await peer(t);
  await send(port, { message: 'Subject: s\r\n\r\nno newline' });
  assert.match(seen.data[0], /no newline\r\n$/);
});

test('SMTPUTF8 is used when the peer offers it and refused when it does not', async (t) => {
  const offered = await peer(t, { ehlo: '250-peer\r\n250 SMTPUTF8' });
  await send(offered.port, { recipients: ['señor@b.test'] });
  assert.match(offered.seen.commands.find((line) => line.startsWith('MAIL')), / SMTPUTF8/);
  const plain = await peer(t);
  const error = await failure(send(plain.port, { recipients: ['señor@b.test'] }));
  assert.equal(error.code, 'SMTPUTF8_UNAVAILABLE');
  assert.equal(plain.seen.data.length, 0);
});

test('the session deadline is separate from the idle timeout', async (t) => {
  const sockets = [];
  const server = createServer((socket) => {
    sockets.push(socket); socket.on('error', () => {});
    let n = 0;
    socket.write('220 slow\r\n');
    socket.on('data', (chunk) => {
      const text = String(chunk);
      const reply = text.startsWith('DATA') ? '354 go' : text.startsWith('QUIT') ? '221 bye' : '250 ok';
      setTimeout(() => socket.write(`${reply}\r\n`), 150 + (n++ * 0));
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  // Each step is under the 400 ms idle timeout; the whole transaction is longer than it.
  assert.deepEqual((await send(server.address().port, { timeoutMs: 400 })).accepted, ['b@b.test']);
});

test('every multicast and reserved IPv4 block is refused', async () => {
  for (const address of ['224.0.0.1', '232.1.1.1', '239.255.255.250', '240.0.0.1', '255.255.255.255']) {
    const error = await failure(sendDirectSmtp({ sender: 'a@a.test', recipient: 'b@b.test', message: 'x\r\n', timeoutMs: 500,
      mxResolver: async () => [{ exchange: address, priority: 1 }] }));
    assert.equal(error.code, 'SMTP_PRIVATE_MX_BLOCKED', address);
  }
});

test('after a lost reply the next MX is not contacted', async (t) => {
  const { port, seen } = await peer(t, { afterData: null });
  await failure(sendDirectSmtp({ sender: 'a@a.test', recipient: 'b@b.test', message: 'x\r\n', port, timeoutMs: 1000, allowPrivateMx: true,
    mxResolver: async () => [{ exchange: '127.0.0.1', priority: 1 }, { exchange: 'localhost', priority: 2 }] }));
  assert.equal(seen.connections, 1);
});

test('a relay that demands authentication keeps the mail queued', async (t) => {
  for (const code of [530, 534, 535, 538]) {
    const { port } = await peer(t, { replies: { MAIL: `${code} 5.7.0 authentication required` } });
    assert.equal((await failure(send(port))).retryable, true, String(code));
  }
});

test('by default a peer that trickles replies is cut off after ten idle timeouts', async (t) => {
  const timers = [];
  const server = createServer((socket) => {
    socket.on('error', () => {});
    socket.write('220 peer\r\n');
    socket.once('data', () => timers.push(setInterval(() => socket.write('250-still\r\n'), 50)));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { timers.forEach(clearInterval); server.closeAllConnections?.(); server.close(); });
  const started = Date.now();
  await failure(send(server.address().port, { timeoutMs: 200 }));
  assert.ok(Date.now() - started < 8000);
  timers.forEach(clearInterval);
});
