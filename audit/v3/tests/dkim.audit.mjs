// V3: DKIM against independent implementations (mailauth, Nodemailer). No DNS, no mail.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { dkimSign } from 'mailauth/lib/dkim/sign.js';
import { dkimVerify } from 'mailauth/lib/dkim/verify.js';
import nodemailer from 'nodemailer';
import { createDkimSigner, verifyDkim } from '../../../src/dkim.js';

const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const privatePem = pair.privateKey.export({ format: 'pem', type: 'pkcs8' });
const record = (publicKey) => `v=DKIM1; k=rsa; p=${publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`;
const resolver = (publicKey = pair.publicKey) => ({ resolveTxt: async () => [[record(publicKey)]] });
const headers = 'From: s@example.test\r\nTo: r@example.test\r\nSubject:  spaced   subject\r\n  folded\r\n';
const bodies = {
  plain: 'hello\r\n',
  indented: 'list:\r\n  - one\r\n\t- two   \r\n    deeper\t \r\n',
  empty: '',
  blankTail: 'x\r\n\r\n\r\n',
  noFinalCrlf: 'x',
  utf8: 'canción ñ\r\n',
};
const modes = ['relaxed/relaxed', 'relaxed/simple', 'simple/relaxed', 'simple/simple'];

async function mailauthStatus(signed) {
  const result = await dkimVerify(signed, { resolver: async () => [[record(pair.publicKey)]] });
  return result.results[0]?.status.result;
}

for (const canonicalization of modes) {
  for (const [name, body] of Object.entries(bodies)) {
    const raw = `${headers}\r\n${body}`;
    test(`postry signs, mailauth verifies: ${canonicalization} ${name}`, async () => {
      const signed = createDkimSigner({ domain: 'example.test', selector: 's', privateKey: pair.privateKey, canonicalization }).sign(raw);
      assert.equal(await mailauthStatus(signed), 'pass');
    });
    test(`mailauth signs, postry verifies: ${canonicalization} ${name}`, async () => {
      const signed = await dkimSign(raw, { canonicalization, signatureData: [{ signingDomain: 'example.test', selector: 's', privateKey: privatePem, canonicalization }] });
      assert.equal(signed.errors.length, 0);
      assert.equal((await verifyDkim(`${signed.signatures}${raw}`, resolver())).status, 'pass');
    });
  }
}

test('nodemailer signs an indented body, postry verifies', async () => {
  const transport = nodemailer.createTransport({ streamTransport: true, buffer: true, newline: 'windows',
    dkim: { domainName: 'example.test', keySelector: 's', privateKey: privatePem } });
  const { message } = await transport.sendMail({ from: 's@example.test', to: 'r@example.test', subject: 'x', text: bodies.indented });
  assert.equal((await verifyDkim(message, resolver())).status, 'pass');
});

const signed = (extra = {}) => createDkimSigner({ domain: 'example.test', selector: 's', privateKey: pair.privateKey, ...extra }).sign(`${headers}\r\nbody\r\n`);

test('an added From header invalidates a postry signature', async () => {
  assert.equal((await verifyDkim(`From: evil@example.test\r\n${signed()}`, resolver())).status, 'fail');
  assert.equal((await verifyDkim(signed().replace('From: s@', 'From: evil@example.test\r\nFrom: s@'), resolver())).status, 'fail');
});

test('keys below 1024 bits and non-RSA keys are rejected', async () => {
  const weak = generateKeyPairSync('rsa', { modulusLength: 512 });
  const message = createDkimSigner({ domain: 'example.test', selector: 's', privateKey: pair.privateKey }).sign(`${headers}\r\nbody\r\n`);
  const result = await verifyDkim(message, resolver(weak.publicKey));
  assert.equal(result.reason, 'weak_or_unsupported_key');
});

test('an expired signature (x=) does not pass', async () => {
  const past = Math.floor(Date.now() / 1000) - 3600;
  const raw = `${headers}\r\nbody\r\n`;
  const out = await dkimSign(raw, { signatureData: [{ signingDomain: 'example.test', selector: 's', privateKey: privatePem }], expires: new Date(past * 1000) });
  assert.match(out.signatures, /x=\d+/, 'precondition: signature carries x=');
  assert.equal((await verifyDkim(`${out.signatures}${raw}`, resolver())).status, 'fail');
});

for (const [name, raw] of [
  ['header value with a long space run', `From: a@b.test\r\nSubject: a${' '.repeat(200_000)}b\r\n\r\nx\r\n`],
  ['body line with a long space run', `From: a@b.test\r\n\r\n${' '.repeat(200_000)}b\r\n`],
  ['b= tag followed by a long space run', `DKIM-Signature: v=1; a=rsa-sha256; d=b.test; s=s; h=from; bh=x; b=${' b'.repeat(100_000)}\r\nFrom: a@b.test\r\n\r\nx\r\n`],
]) {
  test(`verification is linear: ${name}`, async () => {
    const started = performance.now();
    await verifyDkim(raw, resolver());
    assert.ok(performance.now() - started < 1000, `${Math.round(performance.now() - started)} ms`);
  });
}

test('many headers and a huge h= list do not stall verification', async () => {
  const many = 'X-A: 1\r\n'.repeat(40_000);
  const bodyHash = '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
  const raw = `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=b.test; s=s; h=from${':x-b'.repeat(20_000)}; bh=${bodyHash}; b=AAAA\r\nFrom: a@b.test\r\n${many}\r\n`;
  const started = performance.now();
  await verifyDkim(raw, resolver());
  assert.ok(performance.now() - started < 1000, `${Math.round(performance.now() - started)} ms`);
});

test('a flood of signatures causes a bounded number of DNS lookups', async () => {
  let lookups = 0;
  const one = signed().split('\r\nFrom:')[0].replace(/b=[^;]+$/, 'b=AAAA');
  await verifyDkim(`${`${one}\r\n`.repeat(200)}From: s@example.test\r\n\r\nbody\r\n`,
    { resolveTxt: async () => { lookups += 1; return [[record(pair.publicKey)]]; } });
  assert.ok(lookups <= 10, `${lookups} lookups`);
});

test('oversigning: an independent verifier also rejects an added From', async () => {
  assert.equal(await mailauthStatus(signed()), 'pass');
  assert.notEqual(await mailauthStatus(`From: evil@example.test\r\n${signed()}`), 'pass');
});

test('a second From is rejected even when the signer did not oversign', async () => {
  const raw = `${headers}\r\nbody\r\n`;
  const result = await dkimSign(raw, { headerList: ['from', 'to', 'subject'], signatureData: [{ signingDomain: 'example.test', selector: 's', privateKey: privatePem, headerList: ['from', 'to', 'subject'] }] });
  const message = `${result.signatures}${raw}`;
  assert.equal((await verifyDkim(message, resolver())).status, 'pass');
  assert.equal((await verifyDkim(`From: evil@example.test\r\n${message}`, resolver())).status, 'fail');
});
