import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createDkimSigner, verifyDkim } from '../src/dkim.js';
import { dkimSign } from 'mailauth/lib/dkim/sign';
import { dkimVerify } from 'mailauth/lib/dkim/verify';
import { evaluateDmarc, evaluateSpf } from '../src/domain-auth.js';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../src/index.js';

test('DKIM signer and verifier preserve simple/simple bytes and reject changed body', async () => {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const body = 'two  spaces\tremain\r\n\r\n';
  const raw = `From: sender@example.test\r\nSubject: exact\r\n\r\n${body}`;
  const signer = createDkimSigner({ domain: 'example.test', selector: 'test', privateKey: pair.privateKey,
    headers: ['from', 'subject'], canonicalization: 'simple/simple' });
  const signed = signer.sign(raw);
  const resolver = { resolveTxt: async () => [[`v=DKIM1; k=rsa; p=${pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`]] };
  assert.equal((await verifyDkim(signed, resolver)).status, 'pass');
  assert.equal((await verifyDkim(signed.replace('two  spaces', 'two spaces'), resolver)).status, 'fail');
});

test('Postry DKIM signatures verify with mailauth strict mode', async () => {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const body = 'interop body\r\n';
  const raw = `From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: interop\r\n\r\n${body}`;
  const signed = createDkimSigner({ domain: 'example.test', selector: 'interop', privateKey: pair.privateKey }).sign(raw);
  const keyRecord = `v=DKIM1; k=rsa; p=${pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`;
  const result = await dkimVerify(signed, { strict: true, resolver: async () => [[keyRecord]] });
  assert.ok(result.results.some((item) => item.status.result === 'pass'), JSON.stringify(result.results.map((item) => item.status)));
});

test('Postry verifies a mailauth DKIM signature', async () => {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const raw = 'From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: interop\r\n\r\nhello\r\n';
  const signed = await dkimSign(raw, { signatureData: [{ signingDomain: 'example.test', selector: 'interop', privateKey: pair.privateKey.export({ format: 'pem', type: 'pkcs8' }) }] });
  assert.equal(signed.errors.length, 0);
  const keyRecord = `v=DKIM1; k=rsa; p=${pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64')}`;
  assert.equal((await verifyDkim(`${signed.signatures}${raw}`, { resolveTxt: async () => [[keyRecord]] })).status, 'pass');
});

test('SPF redirect is the fallback modifier after mechanisms', async () => {
  const resolver = { resolveTxt: async (name) => name === 'a.test'
    ? [['v=spf1 redirect=other.test ip4:192.0.2.1']]
    : [['v=spf1 -all']] };
  const result = await evaluateSpf({ ip: '192.0.2.1', mailFrom: 'x@a.test', resolver });
  assert.equal(result.result, 'pass');
});

test('DMARC organizational alignment observes private public suffixes', async () => {
  const resolver = { resolveTxt: async (name) => name === '_dmarc.victim.duckdns.org'
    ? [['v=DMARC1; p=reject']] : [] };
  const result = await evaluateDmarc({ fromDomain: 'victim.duckdns.org', envelopeDomain: 'attacker.duckdns.org',
    spfResult: { result: 'pass' }, resolver });
  assert.equal(result.result, 'fail');
  assert.equal(result.spfAligned, false);
});

test('pending domain claims do not block the tenant that proves ownership', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-domain-v2-'));
  const mail = await Postry.create({ dataDir });
  t.after(async () => { await mail.close(); await rm(dataDir, { recursive: true, force: true }); });
  const tenant = (name) => {
    const item = mail.createTenant({ name });
    const project = mail.createProject({ tenantId: item.id, name });
    return mail.createApiKey({ tenantId: item.id, projectId: project.id, name });
  };
  const attacker = tenant('attacker'); const owner = tenant('owner');
  const attackerChallenge = mail.createDomain({ apiKey: attacker.secret, domain: 'victim.example' });
  const challenge = mail.createDomain({ apiKey: owner.secret, domain: 'victim.example' });
  const verified = await mail.verifyDomain({ apiKey: owner.secret, domain: 'victim.example', resolver: {
    resolveTxt: async () => [[challenge.verificationRecord.value]],
  } });
  assert.equal(verified.verified, true);
  await assert.rejects(mail.verifyDomain({ apiKey: attacker.secret, domain: 'victim.example', resolver: {
    resolveTxt: async () => [[attackerChallenge.verificationRecord.value]],
  } }), { statusCode: 409 });
});

test('local tenant can use .test mailboxes without DNS and only captures messages', async (t) => {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-local-v2-'));
  const mail = await Postry.create({ mode: 'local', dataDir });
  t.after(async () => { await mail.close(); await rm(dataDir, { recursive: true, force: true }); });
  const tenant = mail.createTenant({ id: 'local', name: 'Local' });
  const project = mail.createProject({ tenantId: tenant.id, name: 'default' });
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'local' });
  const domain = mail.createDomain({ apiKey: key.secret, domain: 'dev.test' });
  assert.equal(domain.localOnly, true);
  mail.createMailbox({ apiKey: key.secret, address: 'inbox@dev.test' });
  const message = mail.send({ apiKey: key.secret, from: 'sender@dev.test', to: ['inbox@dev.test'], subject: 'local', text: 'captured' });
  assert.equal(mail.processNext().status, 'captured_local');
  assert.equal(mail.db.prepare('SELECT status FROM messages WHERE id=?').get(message.id).status, 'captured_local');
});
