import { randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, constants } from 'node:fs';
import { resolveTxt } from 'node:dns/promises';
import { dirname, join, resolve } from 'node:path';
import { assertBackupKey, isArchive, openArchive } from './backup-archive.js';
import { LocalBlobStore } from './attachments.js';
import { DatabaseSync } from 'node:sqlite';
import { normalizeLimits, ipAllowed } from './access.js';
import { DEFAULT_RETRY_WINDOW_MS } from './delivery.js';
import { startSubmission } from './inbound-smtp.js';
import { createApiServer, listenServer } from './http-api.js';
import { migrateSqlite } from './sqlite-schema.js';
import { createVault } from './vault.js';
import { validateConfig, validateScanner } from './config.js';
import { validateWebhook } from './webhook.js';
import type { Limits, HttpListenOptions, SmtpTransport, TxtResolver, Webhook, WebhookDestinationOptions, Worker, OAuthClients, SmtpConnectionOptions, Scanner, SubmissionListenOptions } from '../types/common.js';
import type { PostryOptions } from '../types/index.js';
import type { Closer } from './http-api.js';
import type { Sqlite, Settings } from './sqlite/context.js';
import { fileSha256, assertOpen, authenticate, restrictionsOf } from './sqlite/context.js';
import * as accountsOps from './sqlite/accounts.js';
import * as domainsOps from './sqlite/domains.js';
import * as mailboxesOps from './sqlite/mailboxes.js';
import * as contentOps from './sqlite/content.js';
import * as maintenanceOps from './sqlite/maintenance.js';
import * as suppressionsOps from './sqlite/suppressions.js';
import * as templatesOps from './sqlite/templates.js';
import * as attachmentsOps from './sqlite/attachments.js';
import * as connectionOps from './connections.js';
import * as operationsOps from './sqlite/operations.js';
import * as userOps from './sqlite/users.js';
import * as routingOps from './sqlite/routing.js';
import * as forwardingOps from './sqlite/forwarding.js';
import * as webhooksOps from './sqlite/webhooks.js';
import * as readingOps from './sqlite/reading.js';
import { audit } from './audit.js';
import * as auditOps from './sqlite/audit.js';
import { environment } from './sqlite/connections.js';
import { validateSmtpOptions } from './smtp-connection.js';
import { validateOAuthClients } from './oauth.js';
import * as messagesOps from './sqlite/messages.js';
import * as queueOps from './sqlite/queue.js';
import * as deliveryOps from './sqlite/delivery.js';
import * as eventsOps from './sqlite/events.js';
import * as inboundOps from './sqlite/inbound.js';

// Every operation receives the facade first and lives in ./sqlite/, grouped by responsibility.
type Args<F> = F extends (store: any, ...args: infer A) => unknown ? A : never;

export class Postry {
  static async create(options: PostryOptions = {}): Promise<Postry> {
    const config = validateConfig(options);
    const oauthClients = validateOAuthClients(options.oauth);
    const dataDir = resolve(config.dataDir);
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const databasePath = resolve(dataDir, config.databaseFile);
    const db = new DatabaseSync(databasePath, { enableForeignKeyConstraints: true });
    const rows = db as unknown as Sqlite;
    migrateSqlite(db);
    // SQLite's own lower() only folds ASCII; search must treat every alphabet alike.
    db.function('casefold', { deterministic: true }, (value) => (typeof value === 'string' ? value.toLowerCase() : null));
    for (const file of [databasePath, `${databasePath}-wal`, `${databasePath}-shm`]) {
      try { if (existsSync(file)) chmodSync(file, 0o600); } catch { /* platform may not support POSIX modes */ }
    }
    return new Postry(rows, dataDir, databasePath, { maxPendingJobs: config.maxPendingJobs, smtpTransport: options.smtpTransport ?? null,
      webhook: options.webhook ?? null, webhookDestinations: options.webhookDestinations ?? {}, limits: options.limits, encryption: options.encryption, allowPublicSmtp: options.allowPublicSmtp === true, domainResolver: options.domainResolver ?? { resolveTxt }, oauthClients, providerFetch: options.providerFetch ?? fetch, providerSending: options.providerSending === true, smtpConnections: validateSmtpOptions(options.smtpConnections), scanner: validateScanner(options.scanner) });
  }
  static async restore({ backupPath, dataDir, sha256, encryptionKey, ...options }: PostryOptions & { backupPath?: string; sha256?: string; encryptionKey?: Buffer } = {}): Promise<Postry> {
    if (typeof backupPath !== 'string' || !backupPath || typeof dataDir !== 'string' || !dataDir) throw new TypeError('backupPath and dataDir are required');
    // A bad option must not leave a half-restored directory behind.
    validateConfig({ ...options, dataDir });
    const source = resolve(backupPath);
    const targetDir = resolve(dataDir);
    const target = resolve(targetDir, options.databaseFile ?? 'postry.sqlite');
    if (!existsSync(source)) throw Object.assign(new Error('backup file not found'), { code: 'ENOENT' });
    if (sha256 !== undefined && await fileSha256(source) !== sha256) throw new Error('backup checksum does not match');
    // A leftover journal from another database would be replayed over the restored copy.
    if (['-wal', '-shm', '-journal'].some((suffix) => existsSync(`${target}${suffix}`))) throw Object.assign(new Error('destination has leftover journal files'), { code: 'EEXIST' });
    // An encrypted backup is opened beside the destination and only used once it proves to be untouched.
    const sealed = isArchive(source);
    if (sealed !== (encryptionKey !== undefined)) throw new Error(sealed ? 'backup is encrypted: an encryption key is required' : 'backup is not encrypted');
    if (!sealed) return Postry.#restoreFrom(source, `${source}.attachments`, targetDir, target, options);
    assertBackupKey(encryptionKey);
    mkdirSync(dirname(targetDir), { recursive: true });
    const staging = mkdtempSync(join(dirname(targetDir), '.restore-'));
    try {
      openArchive(source, staging, encryptionKey);
      return Postry.#restoreFrom(join(staging, 'database'), join(staging, 'attachments'), targetDir, target, options);
    } finally { rmSync(staging, { recursive: true, force: true }); }
  }

  static #restoreFrom(database: string, attachments: string, targetDir: string, target: string, options: PostryOptions): Promise<Postry> {
    const backupDb = new DatabaseSync(database, { readOnly: true });
    try {
      const integrity = backupDb.prepare('PRAGMA integrity_check').all() as Array<{ integrity_check: string }>;
      if (integrity.length !== 1 || integrity[0]!.integrity_check !== 'ok') throw new Error('backup integrity check failed');
    } finally { backupDb.close(); }
    mkdirSync(targetDir, { recursive: true, mode: 0o700 });
    // Attachment files travel beside the backup; each one is checked against its row when it is read.
    if (existsSync(attachments)) cpSync(attachments, join(targetDir, 'attachments'), { recursive: true, errorOnExist: true, force: false });
    copyFileSync(database, target, constants.COPYFILE_EXCL);
    try { chmodSync(target, 0o600); } catch { /* platform may not support POSIX modes */ }
    return Postry.create({ ...options, dataDir: targetDir, databaseFile: options.databaseFile ?? 'postry.sqlite' });
  }
  db: Sqlite;
  dataDir: string;
  databasePath: string;
  blobs: LocalBlobStore;
  limits: Required<Limits>;
  vault: ReturnType<typeof createVault>;
  revalidatedAt: number;
  dsnSecret: Buffer;
  oauthClients: OAuthClients;
  providerFetch: typeof fetch;
  providerSending: boolean;
  smtpConnections: SmtpConnectionOptions;
  scanner: Scanner | null;
  maxPendingJobs: number;
  retryWindowMs: number;
  smtpTransport: SmtpTransport | null;
  webhook: Webhook | null;
  webhookDestinations: WebhookDestinationOptions;
  readonly busyWebhooks = new Set<string>();
  dispatchingEvents: boolean;
  allowPublicSmtp: boolean;
  domainResolver: TxtResolver;
  closed: boolean;
  listeners: Set<Closer>;
  workers: Set<Worker>;
  constructor(db: Sqlite, dataDir: string, databasePath: string, { maxPendingJobs, smtpTransport, webhook, webhookDestinations, allowPublicSmtp, domainResolver, limits, encryption, oauthClients, providerFetch, providerSending, smtpConnections, scanner }: Settings) {
    this.limits = normalizeLimits(limits);
    this.vault = createVault(encryption);
    this.revalidatedAt = 0;
    this.db = db;
    this.dataDir = dataDir;
    this.blobs = new LocalBlobStore(join(dataDir, 'attachments'));
    this.databasePath = databasePath;
    db.exec('CREATE TABLE IF NOT EXISTS instance_secrets (name TEXT PRIMARY KEY, value BLOB NOT NULL)');
    db.prepare("INSERT OR IGNORE INTO instance_secrets(name,value) VALUES('dsn',?)").run(randomBytes(32));
    this.dsnSecret = db.prepare("SELECT value FROM instance_secrets WHERE name='dsn'").get().value;
    this.maxPendingJobs = maxPendingJobs;
    this.retryWindowMs = smtpTransport?.retryWindowMs ?? DEFAULT_RETRY_WINDOW_MS;
    if (!Number.isInteger(this.retryWindowMs) || this.retryWindowMs < 60_000 || this.retryWindowMs > 30 * 24 * 60 * 60 * 1000) throw new RangeError('smtpTransport.retryWindowMs must be from 60000 to 2592000000');
    if (smtpTransport !== null && (!smtpTransport || (!smtpTransport.direct && typeof smtpTransport.host !== 'string'))) throw new TypeError('smtpTransport.host is required unless direct MX delivery is enabled');
    this.smtpTransport = smtpTransport;
    this.webhook = validateWebhook(webhook);
    this.webhookDestinations = webhookDestinations;
    this.dispatchingEvents = false;
    this.allowPublicSmtp = allowPublicSmtp;
    this.domainResolver = domainResolver;
    this.oauthClients = oauthClients;
    this.providerFetch = providerFetch;
    this.providerSending = providerSending;
    this.smtpConnections = smtpConnections;
    this.scanner = scanner;
    this.closed = false;
    this.listeners = new Set();
    this.workers = new Set();
    audit(this, auditOps.auditSink(this));
  }
  createTenant(...args: Args<typeof accountsOps.createTenant>) { return accountsOps.createTenant(this, ...args); }
  createProject(...args: Args<typeof accountsOps.createProject>) { return accountsOps.createProject(this, ...args); }
  createApiKey(...args: Args<typeof accountsOps.createApiKey>) { return accountsOps.createApiKey(this, ...args); }
  rotateApiKey(...args: Args<typeof accountsOps.rotateApiKey>) { return accountsOps.rotateApiKey(this, ...args); }
  createDomain(...args: Args<typeof domainsOps.createDomain>) { return domainsOps.createDomain(this, ...args); }
  verifyDomain(...args: Args<typeof domainsOps.verifyDomain>) { return domainsOps.verifyDomain(this, ...args); }
  listDomains(...args: Args<typeof domainsOps.listDomains>) { return domainsOps.listDomains(this, ...args); }
  revokeApiKey(...args: Args<typeof accountsOps.revokeApiKey>) { return accountsOps.revokeApiKey(this, ...args); }
  deleteMailbox(...args: Args<typeof mailboxesOps.deleteMailbox>) { return mailboxesOps.deleteMailbox(this, ...args); }
  deleteAlias(...args: Args<typeof mailboxesOps.deleteAlias>) { return mailboxesOps.deleteAlias(this, ...args); }
  deleteDomain(...args: Args<typeof domainsOps.deleteDomain>) { return domainsOps.deleteDomain(this, ...args); }
  deleteDraft(...args: Args<typeof contentOps.deleteDraft>) { return contentOps.deleteDraft(this, ...args); }
  deleteTemplate(...args: Args<typeof templatesOps.deleteTemplate>) { return templatesOps.deleteTemplate(this, ...args); }
  purge(...args: Args<typeof maintenanceOps.purge>) { return maintenanceOps.purge(this, ...args); }
  reencrypt(...args: Args<typeof maintenanceOps.reencrypt>) { return maintenanceOps.reencrypt(this, ...args); }
  revalidateDomains(...args: Args<typeof domainsOps.revalidateDomains>) { return domainsOps.revalidateDomains(this, ...args); }
  createMailbox(...args: Args<typeof mailboxesOps.createMailbox>) { return mailboxesOps.createMailbox(this, ...args); }
  listMailboxes(...args: Args<typeof mailboxesOps.listMailboxes>) { return mailboxesOps.listMailboxes(this, ...args); }
  createAlias(...args: Args<typeof mailboxesOps.createAlias>) { return mailboxesOps.createAlias(this, ...args); }
  saveDraft(...args: Args<typeof contentOps.saveDraft>) { return contentOps.saveDraft(this, ...args); }
  listDrafts(...args: Args<typeof contentOps.listDrafts>) { return contentOps.listDrafts(this, ...args); }
  getDraft(...args: Args<typeof contentOps.getDraft>) { return contentOps.getDraft(this, ...args); }
  getMessage(...args: Args<typeof messagesOps.getMessage>) { return messagesOps.getMessage(this, ...args); }
  sendDraft(...args: Args<typeof contentOps.sendDraft>) { return contentOps.sendDraft(this, ...args); }
  saveTemplate(...args: Args<typeof templatesOps.saveTemplate>) { return templatesOps.saveTemplate(this, ...args); }
  listTemplateVersions(...args: Args<typeof templatesOps.listTemplateVersions>) { return templatesOps.listTemplateVersions(this, ...args); }
  renderTemplate(...args: Args<typeof templatesOps.renderTemplate>) { return templatesOps.renderTemplate(this, ...args); }
  send(...args: Args<typeof messagesOps.send>) { return messagesOps.send(this, ...args); }
  claimJob(...args: Args<typeof queueOps.claimJob>) { return queueOps.claimJob(this, ...args); }
  completeJob(...args: Args<typeof queueOps.completeJob>) { return queueOps.completeJob(this, ...args); }
  failJob(...args: Args<typeof queueOps.failJob>) { return queueOps.failJob(this, ...args); }
  processNext(...args: Args<typeof queueOps.processNext>) { return queueOps.processNext(this, ...args); }
  deliverNext(...args: Args<typeof deliveryOps.deliverNext>) { return deliveryOps.deliverNext(this, ...args); }
  replay(...args: Args<typeof messagesOps.replay>) { return messagesOps.replay(this, ...args); }
  addSuppression(...args: Args<typeof suppressionsOps.addSuppression>) { return suppressionsOps.addSuppression(this, ...args); }
  listSuppressions(...args: Args<typeof suppressionsOps.listSuppressions>) { return suppressionsOps.listSuppressions(this, ...args); }
  removeSuppression(...args: Args<typeof suppressionsOps.removeSuppression>) { return suppressionsOps.removeSuppression(this, ...args); }
  startConnection(input: Parameters<typeof connectionOps.startConnection>[1]) { return connectionOps.startConnection(environment(this), input); }
  completeConnection(input: Parameters<typeof connectionOps.completeConnection>[1]) { return connectionOps.completeConnection(environment(this), input); }
  listConnections(input: Parameters<typeof connectionOps.listConnections>[1]) { return connectionOps.listConnections(environment(this), input); }
  verifyConnection(input: Parameters<typeof connectionOps.verifyConnection>[1]) { return connectionOps.verifyConnection(environment(this), input); }
  removeConnection(input: Parameters<typeof connectionOps.removeConnection>[1]) { return connectionOps.removeConnection(environment(this), input); }
  addSmtpConnection(input: Parameters<typeof connectionOps.addSmtpConnection>[1]) { return connectionOps.addSmtpConnection(environment(this), input); }
  addImapConnection(input: Parameters<typeof connectionOps.addImapConnection>[1]) { return connectionOps.addImapConnection(environment(this), input); }
  syncConnection(input: Parameters<typeof connectionOps.syncConnection>[1]) { return connectionOps.syncConnection(environment(this), input); }
  listAttachments(...args: Args<typeof attachmentsOps.listAttachments>) { return attachmentsOps.listAttachments(this, ...args); }
  getAttachment(...args: Args<typeof attachmentsOps.getAttachment>) { return attachmentsOps.getAttachment(this, ...args); }
  cancel(...args: Args<typeof messagesOps.cancel>) { return messagesOps.cancel(this, ...args); }
  resolveDelivery(...args: Args<typeof deliveryOps.resolveDelivery>) { return deliveryOps.resolveDelivery(this, ...args); }
  startWorker(...args: Args<typeof queueOps.startWorker>) { return queueOps.startWorker(this, ...args); }
  queueStats(...args: Args<typeof queueOps.queueStats>) { return queueOps.queueStats(this, ...args); }
  listAuditEvents(...args: Args<typeof auditOps.listAuditEvents>) { return auditOps.listAuditEvents(this, ...args); }
  listKeys(...args: Args<typeof operationsOps.listKeys>) { return operationsOps.listKeys(this, ...args); }
  issueKey(...args: Args<typeof operationsOps.issueKey>) { return operationsOps.issueKey(this, ...args); }
  rotateKey(...args: Args<typeof operationsOps.rotateKey>) { return operationsOps.rotateKey(this, ...args); }
  revokeKey(...args: Args<typeof operationsOps.revokeKey>) { return operationsOps.revokeKey(this, ...args); }
  listDeliveries(...args: Args<typeof operationsOps.listDeliveries>) { return operationsOps.listDeliveries(this, ...args); }
  metrics(...args: Args<typeof operationsOps.metrics>) { return operationsOps.metrics(this, ...args); }
  ready(...args: Args<typeof operationsOps.ready>) { return operationsOps.ready(this, ...args); }
  listEvents(...args: Args<typeof eventsOps.listEvents>) { return eventsOps.listEvents(this, ...args); }
  dispatchEvents(...args: Args<typeof eventsOps.dispatchEvents>) { return eventsOps.dispatchEvents(this, ...args); }
  createUser(...args: Args<typeof userOps.createUser>) { return userOps.createUser(this, ...args); }
  listUsers(...args: Args<typeof userOps.listUsers>) { return userOps.listUsers(this, ...args); }
  deleteUser(...args: Args<typeof userOps.deleteUser>) { return userOps.deleteUser(this, ...args); }
  setPassword(...args: Args<typeof userOps.setPassword>) { return userOps.setPassword(this, ...args); }
  setMembership(...args: Args<typeof userOps.setMembership>) { return userOps.setMembership(this, ...args); }
  setMailboxAccess(...args: Args<typeof userOps.setMailboxAccess>) { return userOps.setMailboxAccess(this, ...args); }
  createUserToken(...args: Args<typeof userOps.createUserToken>) { return userOps.createUserToken(this, ...args); }
  revokeUserTokens(...args: Args<typeof userOps.revokeUserTokens>) { return userOps.revokeUserTokens(this, ...args); }
  signIn(...args: Args<typeof userOps.signIn>) { return userOps.signIn(this, ...args); }
  signOut(...args: Args<typeof userOps.signOut>) { return userOps.signOut(this, ...args); }
  createRule(...args: Args<typeof routingOps.createRule>) { return routingOps.createRule(this, ...args); }
  listRules(...args: Args<typeof routingOps.listRules>) { return routingOps.listRules(this, ...args); }
  deleteRule(...args: Args<typeof routingOps.deleteRule>) { return routingOps.deleteRule(this, ...args); }
  setDomainRouting(...args: Args<typeof routingOps.setDomainRouting>) { return routingOps.setDomainRouting(this, ...args); }
  listDomainRouting(...args: Args<typeof routingOps.listDomainRouting>) { return routingOps.listDomainRouting(this, ...args); }
  releaseMessage(...args: Args<typeof routingOps.releaseMessage>) { return routingOps.releaseMessage(this, ...args); }
  createWebhook(...args: Args<typeof webhooksOps.createWebhook>) { return webhooksOps.createWebhook(this, ...args); }
  listWebhooks(...args: Args<typeof webhooksOps.listWebhooks>) { return webhooksOps.listWebhooks(this, ...args); }
  rotateWebhookSecret(...args: Args<typeof webhooksOps.rotateWebhookSecret>) { return webhooksOps.rotateWebhookSecret(this, ...args); }
  deleteWebhook(...args: Args<typeof webhooksOps.deleteWebhook>) { return webhooksOps.deleteWebhook(this, ...args); }
  listWebhookDeliveries(...args: Args<typeof webhooksOps.listWebhookDeliveries>) { return webhooksOps.listWebhookDeliveries(this, ...args); }
  retryWebhookDelivery(...args: Args<typeof webhooksOps.retryWebhookDelivery>) { return webhooksOps.retryWebhookDelivery(this, ...args); }
  createForwarding(...args: Args<typeof forwardingOps.createForwarding>) { return forwardingOps.createForwarding(this, ...args); }
  confirmForwarding(...args: Args<typeof forwardingOps.confirmForwarding>) { return forwardingOps.confirmForwarding(this, ...args); }
  listForwardings(...args: Args<typeof forwardingOps.listForwardings>) { return forwardingOps.listForwardings(this, ...args); }
  deleteForwarding(...args: Args<typeof forwardingOps.deleteForwarding>) { return forwardingOps.deleteForwarding(this, ...args); }
  forwardPending(...args: Args<typeof forwardingOps.forwardPending>) { return forwardingOps.forwardPending(this, ...args); }
  listMailboxMessages(...args: Args<typeof readingOps.listMailboxMessages>) { return readingOps.listMailboxMessages(this, ...args); }
  getInboundMessage(...args: Args<typeof readingOps.getInboundMessage>) { return readingOps.getInboundMessage(this, ...args); }
  updateInboundMessage(...args: Args<typeof readingOps.updateInboundMessage>) { return readingOps.updateInboundMessage(this, ...args); }
  listFolders(...args: Args<typeof readingOps.listFolders>) { return readingOps.listFolders(this, ...args); }
  replyToMessage(...args: Args<typeof readingOps.replyToMessage>) { return readingOps.replyToMessage(this, ...args); }
  forwardMessage(...args: Args<typeof readingOps.forwardMessage>) { return readingOps.forwardMessage(this, ...args); }
  listThreads(...args: Args<typeof mailboxesOps.listThreads>) { return mailboxesOps.listThreads(this, ...args); }
  listMessages(...args: Args<typeof messagesOps.listMessages>) { return messagesOps.listMessages(this, ...args); }
  listen({ host = '127.0.0.1', port = 0, maxAuthFailuresPerMinute }: HttpListenOptions = {}) {
    assertOpen(this);
    if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('HTTP API can only bind to loopback in this release');
    const server = createApiServer(this, { mode: 'local', maxAuthFailuresPerMinute, authorize: (apiKey, ip) => {
      const key = authenticate(this, apiKey, undefined, true);
      return Boolean(key) && ipAllowed(restrictionsOf(key!), ip);
    } });
    return listenServer(server, { host, port }, this.listeners);
  }
  listenSmtp(...args: Args<typeof inboundOps.listenSmtp>) { return inboundOps.listenSmtp(this, ...args); }
  // Ports 587 (STARTTLS) and 465 (implicitTls) are the caller's choice; the password is a key or user token.
  listenSubmission(options: SubmissionListenOptions = {}) {
    assertOpen(this);
    return startSubmission({ ...options, allowRemote: this.allowPublicSmtp, listeners: this.listeners, send: (input) => this.send(input),
      authorize: (secret, ip) => {
        const owner = authenticate(this, secret, 'send', true);
        return Boolean(owner) && ipAllowed(restrictionsOf(owner!), ip);
      } });
  }
  backup(...args: Args<typeof maintenanceOps.backup>) { return maintenanceOps.backup(this, ...args); }
  exportProject(...args: Args<typeof maintenanceOps.exportProject>) { return maintenanceOps.exportProject(this, ...args); }
  async close() {
    if (this.closed) return;
    await Promise.all([...this.workers].map((worker) => worker.close()));
    this.closed = true;
    await Promise.all([...this.listeners].map((listenerClose) => listenerClose()));
    this.listeners.clear();
    this.db.close();
  }
}
