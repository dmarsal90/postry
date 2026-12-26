import test from 'node:test';
import assert from 'node:assert/strict';
import { account, fixture, message, prove } from './helpers.mjs';

test('V2-001 an unproven registration cannot lock the real owner out of a domain', async (t) => {
  const { mail, key, txt } = await fixture(t);
  const squatter = account(mail, 'squatter');
  mail.createDomain({ apiKey: squatter.key.secret, domain: 'victim.test' });
  await assert.doesNotReject(prove(mail, key, 'victim.test', txt));
});

test('control: a tenant cannot send as, or create addresses on, a domain proven by another tenant', async (t) => {
  const { mail } = await fixture(t);
  const other = account(mail, 'b');
  assert.throws(() => mail.send(message(other.key.secret)), /not been verified/);
  assert.throws(() => mail.createMailbox({ apiKey: other.key.secret, address: 'x@a.test' }), /not been verified/);
  const draft = mail.saveDraft({ apiKey: other.key.secret, from: 'x@a.test', to: ['r@b.test'], subject: 's', text: 't' });
  assert.throws(() => mail.sendDraft({ apiKey: other.key.secret, id: draft.id }), /not been verified/);
});

test('control: a revoked API key is refused', async (t) => {
  const { mail, tenant, project, key } = await fixture(t);
  mail.revokeApiKey({ tenantId: tenant.id, projectId: project.id, keyId: key.id });
  assert.throws(() => mail.send(message(key.secret)), /unauthorized/);
});

test('V2-012 API keys can be given an expiry', async (t) => {
  const { mail, tenant, project } = await fixture(t);
  const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'short', expiresAt: new Date(Date.now() - 1000).toISOString() });
  assert.throws(() => mail.send(message(key.secret)), /unauthorized/);
});
