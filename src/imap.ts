// A user's own IMAP mailbox: what may be asked for and how to read new mail without changing anything on the server.
import { httpError, validateAddress } from './rules.js';
import { login, pinnedHost, secret, type SmtpLogin } from './smtp-connection.js';
import type { SmtpAuth, SmtpConnectionOptions } from '../types/common.js';

const PORTS = [143, 993];
// Same ceiling the SMTP receiver can be configured to accept.
const MAX_IMPORT_BYTES = 10 * 1024 * 1024;
// Bounds a whole session, so that a server that answers slowly enough cannot hold a sync forever.
const SESSION_MS = 120_000;

export interface ImapSettings { host: string; port: number; secure: 'tls' | 'required-starttls'; username: string; folder: string }
export interface ImapCursor { uidValidity: string; lastUid: number }
export type Imported = 'imported' | 'duplicate' | 'skipped' | 'full';

export function validateImapConnection(input: any, { allowPrivateHosts }: SmtpConnectionOptions): { address: string; settings: ImapSettings; login: SmtpLogin } {
  const address = validateAddress(input?.address, 'address').toLowerCase();
  const { host, port = 993, username = address, folder = 'INBOX' } = input;
  const secure = input.secure ?? (port === 143 ? 'required-starttls' : 'tls');
  if (typeof host !== 'string' || !/^[A-Za-z0-9.:-]{1,253}$/.test(host)) throw httpError('host is invalid');
  if (!Number.isInteger(port) || port < 1 || port > 65535 || (!allowPrivateHosts && !PORTS.includes(port))) throw httpError(`port must be one of ${PORTS.join(', ')}`);
  if (secure !== 'tls' && secure !== 'required-starttls') throw httpError('secure must be tls or required-starttls');
  if (!secret(username, 320)) throw httpError('username is invalid');
  if (!secret(folder, 255)) throw httpError('folder is invalid');
  return { address, settings: { host, port, secure, username, folder }, login: login(input.password, input.oauth2) };
}

async function session<T>(settings: ImapSettings, auth: SmtpAuth, options: SmtpConnectionOptions, work: (client: import('imapflow').ImapFlow) => Promise<T>): Promise<T> {
  const { ImapFlow } = await import('imapflow').catch(() => { throw Object.assign(new Error('imapflow is not installed'), { code: 'IMAP_CLIENT_MISSING' }); });
  const host = await pinnedHost(settings.host, options, 'IMAP');
  const client = new ImapFlow({
    host: host.address, port: settings.port, secure: settings.secure === 'tls',
    ...(settings.secure === 'tls' ? {} : { doSTARTTLS: true }),
    ...(host.servername ? { servername: host.servername } : {}),
    tls: { rejectUnauthorized: true, ...(options.ca ? { ca: options.ca } : {}) },
    auth: { user: auth.username, ...(auth.accessToken ? { accessToken: auth.accessToken } : { pass: auth.password! }) },
    logger: false, disableAutoIdle: true, disableCompression: true,
    maxLiteralSize: MAX_IMPORT_BYTES + 1024,
    // Nothing about this machine is announced to the server.
    clientInfo: { name: 'postry', os: '' },
    connectionTimeout: 15_000, greetingTimeout: 15_000, socketTimeout: 30_000,
  });
  // Failures surface through the rejected command; without a listener the event would crash the process.
  client.on('error', () => {});
  const deadline = setTimeout(() => client.close(), SESSION_MS);
  try {
    await client.connect();
    const result = await work(client);
    await client.logout().catch(() => {});
    return result;
  } finally {
    clearTimeout(deadline);
    client.close();
  }
}

const openFolder = (client: import('imapflow').ImapFlow, folder: string) => client.getMailboxLock(folder, { readOnly: true });

// Signs in and opens the folder; nothing is read.
export const checkImap = (settings: ImapSettings, auth: SmtpAuth, options: SmtpConnectionOptions): Promise<void> =>
  session(settings, auth, options, async (client) => { (await openFolder(client, settings.folder)).release(); });

export interface SyncOutcome { imported: number; duplicates: number; skipped: number; hasMore: boolean; stopped?: 'mailbox_full' }
const COUNTERS = { imported: 'imported', duplicate: 'duplicates', skipped: 'skipped' } as const;

// Hands each new message to `consume`, oldest first. `advance` is told how far it is safe to resume from.
export function fetchNew(settings: ImapSettings, auth: SmtpAuth, options: SmtpConnectionOptions, { cursor, limit, consume, advance }:
  { cursor: ImapCursor | undefined; limit: number; consume: (raw: Buffer) => Promise<Imported>; advance: (cursor: ImapCursor) => void }): Promise<SyncOutcome> {
  return session(settings, auth, options, async (client) => {
    const lock = await openFolder(client, settings.folder);
    try {
      const uidValidity = String((client.mailbox as import('imapflow').MailboxObject).uidValidity);
      // A changed UIDVALIDITY means old numbers name other messages: start over and let deduplication drop the repeats.
      let lastUid = cursor?.uidValidity === uidValidity ? cursor.lastUid : 0;
      advance({ uidValidity, lastUid });
      const found = await client.search({ uid: `${lastUid + 1}:*` }, { uid: true });
      if (!found) throw Object.assign(new Error('IMAP search failed'), { code: 'IMAP_SEARCH_FAILED' });
      // `n:*` always matches the newest message, even when its UID is below n.
      const pending = found.filter((uid) => uid > lastUid).sort((a, b) => a - b);
      const outcome: SyncOutcome = { imported: 0, duplicates: 0, skipped: 0, hasMore: pending.length > limit };
      for (const uid of pending.slice(0, limit)) {
        const message = await client.fetchOne(String(uid), { source: { start: 0, maxLength: MAX_IMPORT_BYTES + 1 } }, { uid: true });
        // Gone between the search and the fetch: there is nothing left to import.
        const source = message ? message.source : undefined;
        if (source) {
          const result = source.length > MAX_IMPORT_BYTES ? 'skipped' : await consume(source);
          if (result === 'full') return { ...outcome, hasMore: true, stopped: 'mailbox_full' as const };
          outcome[COUNTERS[result]] += 1;
        }
        lastUid = uid;
        advance({ uidValidity, lastUid });
      }
      return outcome;
    } finally {
      lock.release();
    }
  });
}
