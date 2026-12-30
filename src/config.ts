// Configuration of the embedded engine. Everything is checked before a directory or database is touched.
import { assertKnownOptions } from './rules.js';
import type { PostryOptions } from '../types/index.js';
import type { Scanner } from '../types/common.js';

export interface Config { dataDir: string; databaseFile: string; maxPendingJobs: number }

// Each section names a driver; only the ones this engine really has are accepted.
function section(value: unknown, label: string, driver: string, extra: string[] = [], hint = ''): Record<string, unknown> {
  if (value === undefined) return {};
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new TypeError(`${label} must be an object`);
  assertKnownOptions(value, ['driver', ...extra], label);
  const options = value as Record<string, unknown>;
  if (options.driver !== undefined && options.driver !== driver) throw new TypeError(`${label}.driver must be '${driver}'${hint}`);
  return options;
}

function path(value: unknown, label: string, fallback: string): string {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || !value) throw new TypeError(`${label} must be a non-empty string`);
  return value;
}

export function validateConfig(options: PostryOptions): Config {
  assertKnownOptions(options, ['mode', 'dataDir', 'databaseFile', 'database', 'queue', 'storage', 'smtpTransport', 'webhook', 'webhookDestinations', 'limits', 'encryption', 'allowPublicSmtp', 'domainResolver', 'oauth', 'providerFetch', 'providerSending', 'smtpConnections', 'scanner'], 'Postry');
  if (options.providerSending !== undefined && typeof options.providerSending !== 'boolean') throw new TypeError('providerSending must be a boolean');
  if (options.mode !== undefined && options.mode !== 'local') throw new Error('Only local mode is available in this release');
  section(options.database, 'database', 'sqlite', [], '; for PostgreSQL use PostgresStore from postry/postgres-store');
  section(options.storage, 'storage', 'local');
  const { maxPendingJobs = 1000 } = section(options.queue, 'queue', 'sqlite', ['maxPendingJobs']);
  if (!Number.isInteger(maxPendingJobs) || (maxPendingJobs as number) < 1 || (maxPendingJobs as number) > 100_000) {
    throw new RangeError('queue.maxPendingJobs must be an integer from 1 to 100000');
  }
  return { dataDir: path(options.dataDir, 'dataDir', './postry-data'), databaseFile: path(options.databaseFile, 'databaseFile', 'postry.sqlite'), maxPendingJobs: maxPendingJobs as number };
}

export function validateScanner(scanner: unknown): Scanner | null {
  if (scanner === undefined || scanner === null) return null;
  if (typeof (scanner as Scanner).scan !== 'function') throw new TypeError('scanner must have a scan function');
  return scanner as Scanner;
}
