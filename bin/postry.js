#!/usr/bin/env node
import { Postry } from '../src/index.js';

const [command = 'help', ...args] = process.argv.slice(2);
const option = (name, fallback) => {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : fallback;
};
const dataDir = option('--data-dir', './postry-data');

try {
  if (command === 'version') {
    console.log('postry 0.1.0');
  } else if (command === 'doctor') {
    const [major, minor] = process.versions.node.split('.').map(Number);
    const supported = major > 22 || (major === 22 && minor >= 13);
    if (!supported) process.exitCode = 1;
    console.log(JSON.stringify({ node: process.version, sqlite: 'node:sqlite', supported }, null, 2));
  } else if (command === 'init') {
    const mail = await Postry.create({ mode: 'local', dataDir });
    try {
      const tenant = mail.createTenant({ name: option('--tenant', 'local') });
      const project = mail.createProject({ tenantId: tenant.id, name: option('--project', 'default') });
      const key = mail.createApiKey({ tenantId: tenant.id, projectId: project.id, name: 'initial' });
      console.log(JSON.stringify({ tenant, project, apiKey: key.secret, warning: 'Save this key now; it is shown only once.' }, null, 2));
    } finally { await mail.close(); }
  } else if (command === 'start') {
    const mail = await Postry.create({ mode: 'local', dataDir });
    const address = await mail.listen({ host: '127.0.0.1', port: Number(option('--port', '3000')) });
    console.log(`Postry local API listening at http://${address.host}:${address.port}`);
    const shutdown = async () => { await address.close(); await mail.close(); process.exit(0); };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  } else {
    console.log('Usage: postry <init|doctor|start|version> [--data-dir PATH] [--port PORT]');
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
