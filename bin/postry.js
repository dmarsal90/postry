#!/usr/bin/env node
import { Postry } from '../src/index.js';
import { PostgresStore } from '../src/postgres-store.js';
import { diagnoseDomain } from '../src/domain-diagnostics.js';

const [command = 'help', ...args] = process.argv.slice(2);
const option = (name, fallback) => {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : fallback;
};
const dataDir = option('--data-dir', './postry-data');
const backend = option('--backend', 'sqlite');
if (!['sqlite', 'postgres'].includes(backend)) throw new Error('--backend must be sqlite or postgres');

async function createEngine() {
  if (backend === 'postgres') {
    if (!process.env.POSTRY_DATABASE_URL) throw new Error('POSTRY_DATABASE_URL is required with --backend postgres');
    const store = new PostgresStore({ connectionString: process.env.POSTRY_DATABASE_URL });
    await store.migrate();
    return store;
  }
  return Postry.create({ mode: 'local', dataDir });
}

try {
  if (command === 'version') {
    console.log('postry 0.1.0');
  } else if (command === 'doctor') {
    const [major, minor] = process.versions.node.split('.').map(Number);
    const supported = major > 22 || (major === 22 && minor >= 13);
    if (!supported) process.exitCode = 1;
    console.log(JSON.stringify({ node: process.version, sqlite: 'node:sqlite', supported }, null, 2));
  } else if (command === 'domain-check') {
    const domain = args.find((arg) => !arg.startsWith('--'));
    if (!domain) throw new Error('Usage: postry domain-check <domain>');
    const dkimSelectors = args.flatMap((arg, index) => arg === '--dkim-selector' && args[index + 1] ? [args[index + 1]] : []);
    console.log(JSON.stringify(await diagnoseDomain(domain, {}, { dkimSelectors }), null, 2));
  } else if (command === 'init') {
    const mail = await createEngine();
    try {
      const tenant = await mail.createTenant({ id: 'local', name: option('--tenant', 'local') });
      const project = await mail.createProject({ tenantId: tenant.id, name: option('--project', 'default') });
      const key = await mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'initial' });
      const mailbox = option('--mailbox', 'inbox@local.test');
      const domain = option('--domain', mailbox.slice(mailbox.lastIndexOf('@') + 1));
      const registeredDomain = await mail.createDomain({ apiKey: key.secret, domain });
      console.log(JSON.stringify({ tenant, project, domain: registeredDomain, suggestedMailbox: mailbox, apiKey: key.secret,
        next: 'Create the suggested mailbox and use local capture. .test domains stay inside this SQLite instance and need no DNS.',
        warning: 'Save this API key now; it is shown only once.' }, null, 2));
    } finally { await mail.close(); }
  } else if (command === 'key') {
    const [action] = args;
    const scope = { tenantId: option('--tenant', 'local'), projectId: option('--project') };
    const usage = 'Usage: postry key <create|rotate|revoke> --project ID [--tenant ID] [--key-id ID] [--name NAME] [--scopes read,send,manage] [--expires-at ISO] [--allowed-senders a@b.c,@b.c] [--allowed-ips IP,CIDR]';
    if (!['create', 'rotate', 'revoke'].includes(action) || !scope.projectId || (action !== 'create' && !option('--key-id'))) throw new Error(usage);
    const mail = await createEngine();
    try {
      const result = action === 'create'
        ? await mail.createApiKey({ ...scope, name: option('--name', 'cli'), scopes: option('--scopes')?.split(','), expiresAt: option('--expires-at'),
            allowedSenders: option('--allowed-senders')?.split(','), allowedIps: option('--allowed-ips')?.split(',') })
        : action === 'rotate'
          ? await mail.rotateApiKey({ ...scope, keyId: option('--key-id') })
          : { revoked: await mail.revokeApiKey({ ...scope, keyId: option('--key-id') }) };
      console.log(JSON.stringify(result, null, 2));
    } finally { await mail.close(); }
  } else if (command === 'start') {
    const mail = await createEngine();
    let address;
    let smtpAddress;
    try {
      address = await mail.listen({ host: '127.0.0.1', port: Number(option('--port', '3000')) });
      smtpAddress = await mail.listenSmtp({ host: '127.0.0.1', port: Number(option('--smtp-port', '2525')) });
    } catch (error) {
      await mail.close();
      throw error;
    }
    mail.startWorker({ onError: ({ code }) => console.error(`local queue worker error: ${code}`) });
    console.log(`Postry ${backend} API listening at http://${address.host}:${address.port}`);
    console.log(`Postry local SMTP receiver listening at ${smtpAddress.host}:${smtpAddress.port}`);
    const shutdown = async () => { await mail.close(); process.exit(0); };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  } else {
    console.log('Usage: postry <init|key|doctor|domain-check|start|version> [domain] [--backend sqlite|postgres] [--data-dir PATH] [--port PORT] [--smtp-port PORT]');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
