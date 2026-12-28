import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateDmarc } from '../../../src/domain-auth.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { dns, resolverFor } from './helpers.mjs';

const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;
const options = { skip: connectionString ? false : 'POSTRY_TEST_POSTGRES_URL not set' };

async function setup(t) {
  const store = new PostgresStore({ connectionString, domainResolver: resolverFor(new Map()) });
  await store.migrate();
  t.after(() => store.close());
  const tenant = await store.createTenant({ name: 'parity' });
  const project = await store.createProject({ tenantId: tenant.id, name: 'parity' });
  const key = await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'parity' });
  return { store, key };
}

test('POSTRY-022 PostgreSQL: template output is bounded', options, async (t) => {
  const { store, key } = await setup(t);
  await store.saveTemplate({ apiKey: key.secret, name: 'bomb', subject: 's', text: '{{v}}'.repeat(2000) });
  await assert.rejects(store.renderTemplate({ apiKey: key.secret, name: 'bomb', variables: { v: 'x'.repeat(100_000) } }));
});

test('control PostgreSQL: a template cannot read inherited object members', options, async (t) => {
  const { store, key } = await setup(t);
  await store.saveTemplate({ apiKey: key.secret, name: 'proto', subject: 's', text: '{{constructor}}' });
  assert.equal((await store.renderTemplate({ apiKey: key.secret, name: 'proto', variables: {} })).text, '');
});

test('POSTRY-002 DMARC does not align two tenants of a private public suffix', async () => {
  const result = await evaluateDmarc({ fromDomain: 'victim.duckdns.org', envelopeDomain: 'attacker.duckdns.org', spfResult: { result: 'pass' },
    resolver: dns({ '_dmarc.victim.duckdns.org': 'v=DMARC1; p=reject' }) });
  assert.equal(result.result, 'fail', JSON.stringify(result));
});
