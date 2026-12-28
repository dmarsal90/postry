// Each test asserts the CORRECT behaviour: a failure reproduces the finding named in the title.
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, createSign, createHash } from 'node:crypto';
import { evaluateSpf, evaluateDmarc } from '../../src/domain-auth.js';
import { verifyDkim, createDkimSigner } from '../../src/dkim.js';
import { dns, fixture, raw } from './helpers.mjs';

test('POSTRY-001 SPF honours ip4 CIDR prefixes', async () => {
  const out = await evaluateSpf({ ip: '192.0.2.55', mailFrom: 'a@x.test', resolver: dns({ 'x.test': 'v=spf1 ip4:192.0.2.0/24 -all' }) });
  assert.equal(out.result, 'pass', JSON.stringify(out));
});

test('POSTRY-002 DMARC does not align unrelated domains under a public suffix', async () => {
  const out = await evaluateDmarc({ fromDomain: 'victim.co.uk', envelopeDomain: 'attacker.co.uk', spfResult: { result: 'pass' },
    resolver: dns({ '_dmarc.victim.co.uk': 'v=DMARC1; p=reject' }) });
  assert.equal(out.result, 'fail', JSON.stringify(out));
});

test('POSTRY-010 DMARC applies sp= to subdomains', async () => {
  const out = await evaluateDmarc({ fromDomain: 'mail.victim.test', envelopeDomain: 'other.test', spfResult: { result: 'fail' },
    resolver: dns({ '_dmarc.victim.test': 'v=DMARC1; p=none; sp=reject' }) });
  assert.equal(out.policy, 'reject', JSON.stringify(out));
});

test('POSTRY-011 SPF with no matching mechanism is neutral, not permerror', async () => {
  const out = await evaluateSpf({ ip: '198.51.100.1', mailFrom: 'a@x.test', resolver: dns({ 'x.test': 'v=spf1 ip4:192.0.2.1' }) });
  assert.equal(out.result, 'neutral', JSON.stringify(out));
});

test('POSTRY-011 SPF matches IPv4-mapped client addresses against ip4', async () => {
  const out = await evaluateSpf({ ip: '::ffff:192.0.2.1', mailFrom: 'a@x.test', resolver: dns({ 'x.test': 'v=spf1 ip4:192.0.2.1 -all' }) });
  assert.equal(out.result, 'pass', JSON.stringify(out));
});

const keys = generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { format: 'der', type: 'spki' }, privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const record = dns({ 's._domainkey.x.test': `v=DKIM1; k=rsa; p=${keys.publicKey.toString('base64')}` });

// Corrected: RFC 6376 3.7 signs DKIM-Signature without its trailing CRLF.
function sign(headers, body, h) {
  const bh = createHash('sha256').update(body).digest('base64');
  const value = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=x.test; s=s; h=${h}; bh=${bh}; b=`;
  const used = [];
  for (const name of h.split(':')) {
    const found = headers.find((header) => header.toLowerCase().startsWith(`${name}:`) && !used.includes(header));
    if (found) used.push(found);
  }
  const data = used.map((line) => `${line.slice(0, line.indexOf(':')).toLowerCase()}:${line.slice(line.indexOf(':') + 1).trim()}\r\n`).join('') + `dkim-signature:${value}`;
  const b = createSign('RSA-SHA256').update(data).sign(keys.privateKey, 'base64');
  return `DKIM-Signature: ${value}${b}\r\n${headers.join('\r\n')}\r\n\r\n${body}`;
}

test('POSTRY-012 DKIM rejects a signature that does not cover From', async () => {
  const message = sign(['From: a@x.test', 'Subject: hi'], 'body\r\n', 'subject');
  const out = await verifyDkim(message, record);
  assert.equal(out.status, 'fail', JSON.stringify(out));
});

test('POSTRY-013 DKIM accepts oversigned (absent) headers as RFC 6376 requires', async () => {
  const message = sign(['From: a@x.test', 'Subject: hi'], 'body\r\n', 'from:subject:from');
  const out = await verifyDkim(message, record);
  assert.equal(out.status, 'pass', JSON.stringify(out));
});

test('POSTRY-014 DKIM verifies 8-bit non-UTF-8 bodies on the original bytes', async (t) => {
  const body = Buffer.from('caf\xe9\r\n', 'latin1');
  const bh = createHash('sha256').update(body).digest('base64');
  const value = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=x.test; s=s; h=from; bh=${bh}; b=`;
  const b = createSign('RSA-SHA256').update(`from:a@x.test\r\ndkim-signature:${value}`).sign(keys.privateKey, 'base64');
  const message = Buffer.concat([Buffer.from(`DKIM-Signature: ${value}${b}\r\nFrom: a@x.test\r\n\r\n`), body]);
  const { mail, tenant, project, key } = await fixture(t);
  const box = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'in@local.test', apiKey: key.secret });
  const smtp = await mail.listenSmtp({ port: 0, domainAuth: { verifyDmarc: true, resolver: record } });
  const log = await raw(smtp.port, ['EHLO t\r\n', 'MAIL FROM:<a@x.test>\r\n', `RCPT TO:<${box.address}>\r\n`, 'DATA\r\n',
    Buffer.concat([message, Buffer.from('.\r\n')])]);
  const [stored] = mail.listMailboxMessages({ apiKey: key.secret, mailboxId: box.id });
  assert.ok(stored, log);
  assert.equal(stored.authResults.dkim[0].status, 'pass', JSON.stringify(stored.authResults.dkim[0]));
});

async function rejectListener(t) {
  const { mail, tenant, project, key } = await fixture(t);
  const box = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'in@local.test', apiKey: key.secret });
  const smtp = await mail.listenSmtp({ port: 0, domainAuth: { verifyDmarc: true, verifySpf: true, resolver: dns({ '_dmarc.victim.test': 'v=DMARC1; p=reject' }) } });
  const send = (headers) => raw(smtp.port, ['EHLO t\r\n', 'MAIL FROM:<x@attacker.test>\r\n', `RCPT TO:<${box.address}>\r\n`, 'DATA\r\n', `${headers}\r\n\r\nhi\r\n.\r\n`]);
  return { send, list: () => mail.listMailboxMessages({ apiKey: key.secret, mailboxId: box.id }) };
}

test('POSTRY-003 control: a plain spoofed From is rejected', async (t) => {
  const { send, list } = await rejectListener(t);
  await send('From: ceo@victim.test\r\nSubject: s');
  assert.equal(list().length, 0);
});

test('POSTRY-003 a second From address cannot bypass DMARC reject', async (t) => {
  const { send, list } = await rejectListener(t);
  const log = await send('From: a@attacker.test, ceo@victim.test\r\nSubject: s');
  assert.equal(list().length, 0, `stored: ${JSON.stringify(list()[0]?.authResults)}\n${log}`);
});

test('POSTRY-003 a duplicate From header cannot bypass DMARC reject', async (t) => {
  const { send, list } = await rejectListener(t);
  await send('From: ceo@victim.test\r\nFrom: a@attacker.test\r\nSubject: s');
  assert.equal(list().length, 0, JSON.stringify(list()[0]?.authResults));
});

test('control: bare-LF dot sequences do not smuggle a second message', async (t) => {
  const { mail, tenant, project, key } = await fixture(t);
  const box = mail.createMailbox({ tenantId: tenant.id, projectId: project.id, address: 'in@local.test', apiKey: key.secret });
  const smtp = await mail.listenSmtp({ port: 0 });
  for (const terminator of ['\n.\n', '\n.\r\n', '\r\n.\n', '\r.\r']) {
    await raw(smtp.port, ['EHLO t\r\n', 'MAIL FROM:<a@x.test>\r\n', `RCPT TO:<${box.address}>\r\n`, 'DATA\r\n',
      `Subject: one\r\n\r\nbody${terminator}MAIL FROM:<evil@x.test>\r\nRCPT TO:<${box.address}>\r\nDATA\r\nSubject: smuggled\r\n\r\nx\r\n.\r\n`]);
  }
  const subjects = mail.listMailboxMessages({ apiKey: key.secret, mailboxId: box.id }).map((m) => m.subject);
  assert.ok(!subjects.includes('smuggled'), JSON.stringify(subjects));
});

test('control: the signer and verifier round-trip', async () => {
  const signer = createDkimSigner({ domain: 'x.test', selector: 's', privateKey: keys.privateKey, headers: ['from'] });
  assert.equal((await verifyDkim(signer.sign('From: a@x.test\r\n\r\nb\r\n'), record)).status, 'pass');
});
