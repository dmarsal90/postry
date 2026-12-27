// V3: corrected versions of earlier audit cases whose fixtures contradict a specification or another case.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import { dkimVerify } from 'mailauth/lib/dkim/verify.js';
import { verifyDkim } from '../../../src/dkim.js';
import { fixture, message, sink, wait } from '../../v2/tests/helpers.mjs';

const keys = generateKeyPairSync('rsa', { modulusLength: 2048 });
const record = `v=DKIM1; k=rsa; p=${keys.publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`;
const resolver = { resolveTxt: async () => [[record]] };
const independent = async (raw) => (await dkimVerify(raw, { resolver: resolver.resolveTxt })).results[0].status.result;

// tail: what follows the DKIM-Signature field in the signed data. RFC 6376 3.7 says nothing.
function signed({ h, data, body = 'x\r\n', headers, tail = '' }) {
  const value = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=x.test; s=s; h=${h}; bh=${createHash('sha256').update(Buffer.from(body, 'latin1')).digest('base64')}; b=`;
  const b = createSign('RSA-SHA256').update(`${data}dkim-signature:${value}${tail}`).sign(keys.privateKey, 'base64');
  return Buffer.from(`DKIM-Signature: ${value}${b}\r\n${headers}\r\n\r\n${body}`, 'latin1');
}

const cases = {
  'oversigned absent headers (V1 POSTRY-013)': { h: 'from:subject:from', data: 'from:a@x.test\r\nsubject:hi\r\n', headers: 'From: a@x.test\r\nSubject: hi' },
  '8-bit non-UTF-8 body (V1 POSTRY-014)': { h: 'from', data: 'from:a@x.test\r\n', headers: 'From: a@x.test', body: 'caf\xe9\r\n' },
  'whitespace around h= colons (V2-005)': { h: 'from : subject', data: 'from:a@x.test\r\nsubject:s\r\n', headers: 'From: a@x.test\r\nSubject: s' },
};
for (const [name, options] of Object.entries(cases)) {
  test(`${name}: a conformant signature passes here and in mailauth`, async () => {
    const raw = signed(options);
    assert.equal(await independent(raw), 'pass');
    assert.equal((await verifyDkim(raw, resolver)).status, 'pass');
  });
  test(`${name}: the trailing-CRLF fixture fails here as it does in mailauth`, async () => {
    const raw = signed({ ...options, tail: '\r\n' });
    assert.equal(await independent(raw), 'fail');
    assert.equal((await verifyDkim(raw, resolver)).status, 'fail');
  });
}

test('POSTRY-029 (direct, opted-in loopback): an accepted recipient is persisted before the next one is attempted', async (t) => {
  let replies = 0;
  const smtp = await sink(t, { delayMs: () => (replies++ === 0 ? 0 : 2000) });
  const transport = { direct: true, allowPrivateMx: true, port: smtp.port, timeoutMs: 8000, mxResolver: async () => [{ exchange: '127.0.0.1', priority: 1 }] };
  const { mail, key } = await fixture(t, { smtpTransport: transport });
  mail.send(message(key.secret, { to: ['r@a-first.test', 'r@b-second.test'] }));
  const running = mail.deliverNext();
  await wait(700);
  const recorded = mail.db.prepare("SELECT count(*) AS n FROM delivery_recipients WHERE status='accepted'").get().n;
  const onWire = smtp.received.length;
  await running;
  assert.equal(onWire, 2);
  assert.ok(recorded >= 1);
});
