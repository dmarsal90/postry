#!/usr/bin/env node
import { closeSync, existsSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { Postry } from '../src/index.js';
import { PostgresStore } from '../src/postgres-store.js';
import { diagnoseDomain } from '../src/domain-diagnostics.js';
import { loadConfig, port } from './config.js';
import { listenControl, requestStop } from './control.js';

const USAGE = `Usage: postry <command> [--config FILE] [--backend sqlite|postgres] [--data-dir PATH]
  init --key-file FILE [--tenant NAME] [--project NAME] [--mailbox ADDRESS] [--domain DOMAIN]
  key <create|rotate|revoke> [--key-file FILE] --project ID [--tenant ID] [--key-id ID] [--name NAME] [--scopes read,send,manage] [--expires-at ISO] [--allowed-senders a@b.c,@b.c] [--allowed-ips IP,CIDR]
  start [--port PORT] [--smtp-port PORT]
  stop | health [--port PORT]
  config validate | migrate | backup --out FILE | restore --from FILE [--sha256 HASH]   (both: [--encryption-key-file FILE])
  export --project ID --out FILE [--tenant ID]
  purge --older-than-days N   (API key in POSTRY_API_KEY; deletes for good)
  domains <list|add|verify> [DOMAIN] | mailboxes <list|add> [ADDRESS] | queue   (API key in POSTRY_API_KEY)
  domain-check DOMAIN [--dkim-selector NAME] | doctor | version`;

const STRINGS = ['config', 'data-dir', 'backend', 'port', 'smtp-port', 'tenant', 'project', 'mailbox', 'domain', 'key-id', 'name', 'scopes', 'expires-at', 'allowed-senders', 'allowed-ips', 'key-file', 'out', 'from', 'sha256', 'encryption-key-file', 'older-than-days'];

const print = (value) => console.log(JSON.stringify(value, null, 2));

async function createEngine({ backend, dataDir, smtpTransport, attachmentStore }) {
  if (backend === 'postgres') {
    if (!process.env.POSTRY_DATABASE_URL) throw new Error('POSTRY_DATABASE_URL is required with --backend postgres');
    const store = new PostgresStore({ connectionString: process.env.POSTRY_DATABASE_URL, smtpTransport, attachmentStore });
    await store.migrate();
    return store;
  }
  return Postry.create({ mode: 'local', dataDir, smtpTransport });
}

async function withEngine(settings, work) {
  const mail = await createEngine(settings);
  try { return await work(mail); } finally { await mail.close(); }
}

// Reading or copying a database that is not there must not create an empty one.
function existing(settings) {
  if (settings.backend === 'sqlite' && !existsSync(join(settings.dataDir, 'postry.sqlite'))) throw new Error(`no Postry database in ${settings.dataDir}`);
  return settings;
}

function apiKey() {
  if (!process.env.POSTRY_API_KEY) throw new Error('set POSTRY_API_KEY to an API key of the project');
  return process.env.POSTRY_API_KEY;
}

function required(value, usage) {
  if (!value) throw new Error(`Usage: postry ${usage}`);
  return value;
}

// A new key never reaches the console, where logs would keep it. The file is opened before the key is
// issued, so a path that cannot be written does not cost the key being rotated.
async function intoKeyFile(path, command, issue) {
  required(path, `${command} --key-file FILE (a new file that receives the API key)`);
  const file = openSync(path, 'wx', 0o600);
  let written = false;
  try {
    const { secret, report } = await issue();
    writeFileSync(file, `${secret}\n`);
    written = true;
    print({ ...report, keyFile: path });
  } finally {
    closeSync(file);
    if (!written) rmSync(path, { force: true });
  }
}

function sqliteOnly(settings, command) {
  if (settings.backend !== 'sqlite') throw new Error(`${command} works on SQLite; for PostgreSQL use pg_dump and pg_restore`);
}

// 32 random bytes as base64 or hex, e.g. `openssl rand -base64 32`. The value is never echoed back.
function backupKey(path) {
  if (path === undefined) return undefined;
  const text = readFileSync(path, 'utf8').trim();
  const key = Buffer.from(text, /^[0-9a-fA-F]{64}$/.test(text) ? 'hex' : 'base64');
  if (key.length !== 32 || !/^[A-Za-z0-9+/_-]+=?$/.test(text)) throw new Error('--encryption-key-file must hold 32 random bytes in base64 or hex');
  return key;
}

async function start(settings) {
  let mail;
  let control;
  let stopping;
  const shutdown = () => {
    stopping ??= (async () => {
      let reply = 'stopped';
      try { await mail?.close(); } catch (error) { reply = 'failed'; console.error(`shutdown failed: ${error.message}`); }
      control.close(reply);
      process.exitCode = reply === 'stopped' ? 0 : 1;
    })();
  };
  // Taken first, so a second start on the same data stops before touching the database.
  control = await listenControl(settings.dataDir, shutdown);
  let address;
  let smtpAddress;
  try {
    mail = await createEngine(settings);
    address = await mail.listen({ host: '127.0.0.1', port: settings.apiPort });
    smtpAddress = await mail.listenSmtp({ host: '127.0.0.1', port: settings.smtpPort });
  } catch (error) {
    await mail?.close();
    control.close();
    throw error;
  }
  // Before anything is announced: whoever reads it may signal at once, and that must still close cleanly.
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  mail.startWorker({ onError: ({ code }) => console.error(`local queue worker error: ${code}`) });
  console.log(`Postry ${settings.backend} API listening at http://${address.host}:${address.port}`);
  console.log(`Postry local SMTP receiver listening at ${smtpAddress.host}:${smtpAddress.port}`);
  const { smtpTransport } = settings;
  console.log(smtpTransport ? `Outgoing mail is sent ${smtpTransport.direct ? 'directly to each recipient domain' : `through ${smtpTransport.host}:${smtpTransport.port}`}` : 'Outgoing mail is captured, not sent');
}

const COMMANDS = {
  version: () => console.log('postry 0.1.0'),
  doctor: () => {
    const [major, minor] = process.versions.node.split('.').map(Number);
    const supported = major > 22 || (major === 22 && minor >= 13);
    if (!supported) process.exitCode = 1;
    print({ node: process.version, sqlite: 'node:sqlite', supported });
  },
  'domain-check': async (_settings, [domain], values) => {
    required(domain, 'domain-check <domain>');
    print(await diagnoseDomain(domain, {}, { dkimSelectors: values['dkim-selector'] ?? [] }));
  },
  init: (settings, _args, values) => intoKeyFile(values['key-file'], 'init', () => withEngine(settings, async (mail) => {
    const tenant = await mail.createTenant({ id: 'local', name: values.tenant ?? 'local' });
    const project = await mail.createProject({ tenantId: tenant.id, name: values.project ?? 'default' });
    const key = await mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'initial' });
    const mailbox = values.mailbox ?? 'inbox@local.test';
    const domain = values.domain ?? mailbox.slice(mailbox.lastIndexOf('@') + 1);
    const registeredDomain = await mail.createDomain({ apiKey: key.secret, domain });
    return { secret: key.secret, report: { tenant, project, domain: registeredDomain, suggestedMailbox: mailbox,
      next: 'Create the suggested mailbox and use local capture. .test domains stay inside this SQLite instance and need no DNS.' } };
  })),
  key: (settings, [action], values) => {
    const scope = { tenantId: values.tenant ?? 'local', projectId: values.project };
    const keyId = values['key-id'];
    if (!['create', 'rotate', 'revoke'].includes(action) || !scope.projectId || (action !== 'create' && !keyId)) {
      throw new Error('Usage: postry key <create|rotate|revoke> --project ID [--tenant ID] [--key-file FILE] [--key-id ID] [--name NAME] [--scopes read,send,manage] [--expires-at ISO] [--allowed-senders a@b.c,@b.c] [--allowed-ips IP,CIDR]');
    }
    const change = () => withEngine(settings, async (mail) => {
      const run = {
        create: () => mail.createApiKey({ ...scope, name: values.name ?? 'cli', scopes: values.scopes?.split(','), expiresAt: values['expires-at'],
          allowedSenders: values['allowed-senders']?.split(','), allowedIps: values['allowed-ips']?.split(',') }),
        rotate: () => mail.rotateApiKey({ ...scope, keyId }),
        revoke: async () => ({ revoked: await mail.revokeApiKey({ ...scope, keyId }) }),
      };
      return run[action]();
    });
    if (action === 'revoke') return change().then(print);
    return intoKeyFile(values['key-file'], `key ${action}`, async () => {
      const { secret, ...report } = await change();
      return { secret, report };
    });
  },
  start,
  stop: async (settings) => {
    await requestStop(settings.dataDir);
    console.log('Postry stopped');
  },
  health: async (settings) => {
    let status = 'unreachable';
    try {
      const response = await fetch(`http://127.0.0.1:${settings.apiPort}/api/v1/ready`, { signal: AbortSignal.timeout(5000) });
      status = response.ok ? 'ready' : 'unavailable';
    } catch { /* reported as unreachable */ }
    if (status !== 'ready') process.exitCode = 1;
    print({ status });
  },
  config: (settings, [action]) => {
    required(action === 'validate', 'config validate [--config FILE]');
    const { smtpTransport, attachmentStore, backend, dataDir, apiPort, smtpPort } = settings;
    print({ valid: true, backend, dataDir, apiPort, smtpPort, delivery: smtpTransport ? (smtpTransport.direct ? 'direct' : 'relay') : 'capture',
      ...(attachmentStore && { attachments: 's3' }) });
  },
  migrate: (settings) => withEngine(settings, () => console.log('The database schema is up to date')),
  backup: (settings, _args, values) => {
    sqliteOnly(settings, 'backup');
    const destination = required(values.out, 'backup --out FILE');
    const encryptionKey = backupKey(values['encryption-key-file']);
    return withEngine(existing(settings), async (mail) => print(await mail.backup({ destination, encryptionKey })));
  },
  restore: async (settings, _args, values) => {
    sqliteOnly(settings, 'restore');
    const backupPath = required(values.from, 'restore --from FILE --data-dir PATH [--sha256 HASH]');
    const mail = await Postry.restore({ backupPath, dataDir: settings.dataDir, sha256: values.sha256, encryptionKey: backupKey(values['encryption-key-file']) });
    await mail.close();
    console.log(`Restored into ${settings.dataDir}`);
  },
  export: (settings, _args, values) => {
    const usage = 'export --project ID --out FILE [--tenant ID]';
    const scope = { tenantId: values.tenant ?? 'local', projectId: required(values.project, usage), destination: required(values.out, usage) };
    return withEngine(existing(settings), async (mail) => print(await mail.exportProject(scope)));
  },
  // Days, not a date, so that the same scheduled line stays right every time it runs.
  purge: (settings, _args, values) => {
    const days = values['older-than-days'] ?? '';
    required(/^[1-9]\d{0,4}$/.test(days), 'purge --older-than-days N (a whole number of days, at least 1)');
    const key = apiKey();
    const before = new Date(Date.now() - Number(days) * 86_400_000).toISOString();
    return withEngine(existing(settings), async (mail) => print({ before, ...await mail.purge({ apiKey: key, before }) }));
  },
  domains: (settings, [action, domain]) => {
    const usage = 'domains <list|add|verify> [DOMAIN]';
    required(['list', 'add', 'verify'].includes(action) && (action === 'list' || domain), usage);
    const key = apiKey();
    return withEngine(existing(settings), async (mail) => {
      if (action === 'list') return print(await mail.listDomains({ apiKey: key }));
      print(await mail[action === 'add' ? 'createDomain' : 'verifyDomain']({ apiKey: key, domain }));
    });
  },
  mailboxes: (settings, [action, address]) => {
    required(action === 'list' || (action === 'add' && address), 'mailboxes <list|add> [ADDRESS]');
    const key = apiKey();
    return withEngine(existing(settings), async (mail) => print(action === 'list'
      ? await mail.listMailboxes({ apiKey: key, limit: 100 })
      : await mail.createMailbox({ apiKey: key, address })));
  },
  queue: (settings) => {
    const key = apiKey();
    return withEngine(existing(settings), async (mail) => print(await mail.queueStats({ apiKey: key })));
  },
};

try {
  // The option names come from a list, which the type of parseArgs cannot follow.
  const { values, positionals } = /** @type {{ values: any, positionals: string[] }} */ (parseArgs({ allowPositionals: true,
    options: { ...Object.fromEntries(STRINGS.map((name) => [name, { type: 'string' }])), 'dkim-selector': { type: 'string', multiple: true } } }));
  const [command = 'help', ...args] = positionals;
  if (!Object.hasOwn(COMMANDS, command)) {
    console.log(USAGE);
    if (command !== 'help') process.exitCode = 1;
  } else {
    // These run even when the configuration is broken or its secrets are not exported.
    const config = ['version', 'doctor', 'domain-check'].includes(command) ? {} : loadConfig(values.config);
    const settings = { ...config, backend: values.backend ?? config.backend ?? 'sqlite', dataDir: values['data-dir'] ?? config.dataDir ?? './postry-data',
      apiPort: port(values.port, '--port', config.apiPort), smtpPort: port(values['smtp-port'], '--smtp-port', config.smtpPort) };
    if (!['sqlite', 'postgres'].includes(settings.backend)) throw new Error('--backend must be sqlite or postgres');
    // SQLite keeps its files beside the database, where backup and restore expect them.
    if ('attachmentStore' in config && config.attachmentStore && settings.backend !== 'postgres') throw new Error('s3 applies only to the postgres backend');
    await COMMANDS[command](settings, args, values);
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
