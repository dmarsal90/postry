// The CLI's configuration file: JSON, unknown keys refused, secrets only by environment variable or file.
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createDkimSigner } from '../src/dkim.js';
import { S3ObjectStore } from '../src/s3-object-store.js';

function object(value, label, keys) {
  if (value === undefined) return {};
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error(`${label} must be an object`);
  const unknown = Object.keys(value).find((key) => !keys.includes(key));
  if (unknown !== undefined) throw new Error(`${label} has an unknown key: ${unknown}`);
  return value;
}

function text(value, label) {
  if (typeof value !== 'string' || !value) throw new Error(`${label} must be a non-empty string`);
  return value;
}

export function port(value, label, fallback) {
  if (value === undefined) return fallback;
  const number = Number(value);
  if (value === '' || !Number.isInteger(number) || number < 0 || number > 65535) throw new Error(`${label} must be a port number`);
  return number;
}

function dkimSigner(value, base) {
  const { domain, selector, privateKeyFile } = object(value, 'delivery.dkim', ['domain', 'selector', 'privateKeyFile']);
  const privateKey = readFileSync(resolve(base, text(privateKeyFile, 'delivery.dkim.privateKeyFile')), 'utf8');
  return createDkimSigner({ domain, selector, privateKey });
}

// Without a delivery section nothing leaves the machine: messages are captured.
function transport(value, base, env) {
  const options = object(value, 'delivery', ['mode', 'host', 'port', 'secure', 'username', 'passwordEnv', 'name', 'dkim']);
  const { mode = 'capture' } = options;
  const allowed = { capture: [], direct: ['name', 'dkim'], relay: ['name', 'dkim', 'host', 'port', 'secure', 'username', 'passwordEnv'] };
  if (!Object.hasOwn(allowed, mode)) throw new Error('delivery.mode must be capture, direct or relay');
  const extra = Object.keys(options).find((key) => key !== 'mode' && !allowed[mode].includes(key));
  if (extra !== undefined) throw new Error(`delivery.${extra} does not apply to mode ${mode}`);
  if (mode === 'capture') return null;
  const common = {
    ...(options.name === undefined ? {} : { helo: text(options.name, 'delivery.name') }),
    ...(options.dkim === undefined ? {} : { dkim: dkimSigner(options.dkim, base) }),
  };
  // Receiving servers judge direct delivery by the name it greets them with.
  if (mode === 'direct') {
    text(options.name, 'delivery.name');
    return { direct: true, ...common };
  }
  const { secure = 'required-starttls' } = options;
  if (!['tls', 'required-starttls', 'starttls'].includes(secure)) throw new Error('delivery.secure must be tls, required-starttls or starttls');
  const relay = { ...common, host: text(options.host, 'delivery.host'), port: port(options.port, 'delivery.port', secure === 'tls' ? 465 : 587), secure };
  if (options.username === undefined && options.passwordEnv === undefined) return relay;
  const username = text(options.username, 'delivery.username');
  const variable = text(options.passwordEnv, 'delivery.passwordEnv');
  // The value is not repeated: someone may have written the password itself there.
  if (!env[variable]) throw new Error('the environment variable named by delivery.passwordEnv is not set');
  // Opportunistic STARTTLS can be stripped on the way, which would expose the password.
  if (secure === 'starttls') throw new Error('delivery.secure must be tls or required-starttls when a password is used');
  return { ...relay, auth: { username, password: env[variable] } };
}

// Where the attachments of a PostgreSQL store live. Nothing connects until an attachment is touched.
function attachmentStore(value, env) {
  if (value === undefined) return undefined;
  const { endpoint, region, bucket, accessKeyIdEnv, secretAccessKeyEnv } = object(value, 's3', ['endpoint', 'region', 'bucket', 'accessKeyIdEnv', 'secretAccessKeyEnv']);
  // As above: neither the name nor the value is repeated.
  const secret = (name, label) => {
    const found = env[text(name, label)];
    if (!found) throw new Error(`the environment variable named by ${label} is not set`);
    return found;
  };
  return new S3ObjectStore({ endpoint: text(endpoint, 's3.endpoint'), region, bucket: text(bucket, 's3.bucket'),
    accessKeyId: secret(accessKeyIdEnv, 's3.accessKeyIdEnv'), secretAccessKey: secret(secretAccessKeyEnv, 's3.secretAccessKeyEnv') });
}

export function loadConfig(path, env = process.env) {
  let parsed = {};
  if (path !== undefined) {
    try { parsed = JSON.parse(readFileSync(path, 'utf8')); }
    // A JSON error quotes the file, which may hold a secret written by mistake.
    catch (error) { throw new Error(`cannot read the configuration file: ${error instanceof SyntaxError ? 'it is not valid JSON' : error.message}`); }
  }
  const base = path === undefined ? '.' : dirname(path);
  const file = object(parsed, 'configuration', ['backend', 'dataDir', 'api', 'smtp', 'delivery', 's3']);
  return {
    backend: file.backend,
    dataDir: file.dataDir === undefined ? undefined : resolve(base, text(file.dataDir, 'dataDir')),
    apiPort: port(object(file.api, 'api', ['port']).port, 'api.port', 3000),
    smtpPort: port(object(file.smtp, 'smtp', ['port']).port, 'smtp.port', 2525),
    smtpTransport: transport(file.delivery, base, env),
    attachmentStore: attachmentStore(file.s3, env),
  };
}
