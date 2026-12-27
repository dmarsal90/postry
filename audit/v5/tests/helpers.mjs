// V5 helpers: the same scenario runs against both backends. Loopback only; no real DNS or mail.
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';
import { account, fixture, prove, resolverFor } from '../../v2/tests/helpers.mjs';

export const connectionString = process.env.POSTRY_TEST_POSTGRES_URL;

async function sqlite(t, options) {
  const env = await fixture(t, options);
  const other = account(env.mail, 'b');
  let current = env.mail;
  return { store: env.mail, txt: env.txt, key: env.key.secret, otherKey: other.key.secret, worker: () => (options.smtpTransport ? env.mail.deliverNext() : env.mail.processNext()),
    query: (sql, ...args) => current.db.prepare(sql).all(...args),
    // Opens the same database again with other options, as a restarted process would.
    reopen: async (next) => { await current.close(); current = await Postry.create({ dataDir: env.dataDir, ...next }); const opened = current; t.after(() => opened.close()); return opened; } };
}

async function postgres(t, options) {
  const txt = new Map();
  const store = new PostgresStore({ connectionString, domainResolver: resolverFor(txt), ...options });
  await store.migrate();
  await store.pool.query('TRUNCATE postry_tenants CASCADE');
  await store.pool.query('TRUNCATE postry_mailbox_addresses, postry_smtp_rate_limits');
  t.after(() => store.close());
  const make = async (name) => {
    const tenant = await store.createTenant({ name });
    const project = await store.createProject({ tenantId: tenant.id, name });
    return (await store.createApiKey({ tenantId: tenant.id, projectId: project.id, name })).secret;
  };
  const key = await make('a');
  await prove(store, { secret: key }, 'a.test', txt);
  return { store, txt, key, otherKey: await make('b'),
    worker: async () => {
      if (options.smtpTransport) return store.deliverNext();
      const job = await store.claimMessage();
      if (job) await store.completeMessage({ tenantId: job.tenant_id, projectId: job.project_id, jobId: job.id, workerId: job.workerId });
      return job;
    },
    query: async (sql, ...args) => (await store.pool.query(sql, args)).rows,
    reopen: async (next) => { const again = new PostgresStore({ connectionString, ...next }); await again.migrate(); t.after(() => again.close()); return again; } };
}

// Registers one test per backend. PostgreSQL is skipped only when it is not configured (CI fails instead).
export function both(test, name, body) {
  test(`sqlite: ${name}`, (t) => body(t, (options = {}) => sqlite(t, options), 'sqlite'));
  test(`postgres: ${name}`, { skip: connectionString ? false : 'no PostgreSQL' }, (t) => body(t, (options = {}) => postgres(t, options), 'postgres'));
}
