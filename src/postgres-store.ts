import { resolveTxt } from 'node:dns/promises';
import { Pool } from 'pg';
import type { PoolClient } from 'pg';
import { normalizeLimits, ipAllowed } from './access.js';
import { DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_WINDOW_MS } from './delivery.js';
import { startSubmission } from './inbound-smtp.js';
import { createApiServer, listenServer } from './http-api.js';
import { PostgresQueue } from './postgres-queue.js';
import { createVault } from './vault.js';
import { assertKnownOptions } from './rules.js';
import { validateWebhook } from './webhook.js';
import type { Limits, HttpListenOptions, SmtpTransport, TxtResolver, Webhook, WebhookDestinationOptions, Worker, BlobStore, OAuthClients, SmtpConnectionOptions, Scanner, SubmissionListenOptions } from '../types/common.js';
import type { PostgresStoreOptions } from '../types/postgres-store.js';
import type { Closer } from './http-api.js';
import { assertInteger, authenticate } from './postgres/context.js';
import * as maintenanceOps from './postgres/maintenance.js';
import * as accountsOps from './postgres/accounts.js';
import * as mailboxesOps from './postgres/mailboxes.js';
import * as domainsOps from './postgres/domains.js';
import * as contentOps from './postgres/content.js';
import * as inboundOps from './postgres/inbound.js';
import * as queueOps from './postgres/queue.js';
import * as eventsOps from './postgres/events.js';
import * as suppressionsOps from './postgres/suppressions.js';
import * as templatesOps from './postgres/templates.js';
import * as attachmentsOps from './postgres/attachments.js';
import * as connectionOps from './connections.js';
import * as operationsOps from './postgres/operations.js';
import * as userOps from './postgres/users.js';
import * as routingOps from './postgres/routing.js';
import * as forwardingOps from './postgres/forwarding.js';
import * as webhooksOps from './postgres/webhooks.js';
import * as readingOps from './postgres/reading.js';
import { audit } from './audit.js';
import * as auditOps from './postgres/audit.js';
import { environment } from './postgres/connections.js';
import { validateSmtpOptions } from './smtp-connection.js';
import { validateScanner } from './config.js';
import { validateOAuthClients } from './oauth.js';
import * as messagesOps from './postgres/messages.js';
import * as deliveryOps from './postgres/delivery.js';

// Every operation receives the facade first and lives in ./postgres/, grouped by responsibility.
type Args<F> = F extends (store: any, ...args: infer A) => unknown ? A : never;

export class PostgresStore {
  dsnSecret: Buffer | undefined;
  pool: Pool;
  ownsPool: boolean;
  onPoolError: () => void;
  maxPendingJobs: number;
  maxAttempts: number;
  retryWindowMs: number;
  queue: PostgresQueue;
  listeners: Set<Closer>;
  workers: Set<Worker>;
  smtpTransport: SmtpTransport | null;
  closing?: Promise<void>;
  domainResolver: TxtResolver;
  limits: Required<Limits>;
  vault: ReturnType<typeof createVault>;
  revalidatedAt: number;
  webhook: Webhook | null;
  webhookDestinations?: WebhookDestinationOptions;
  readonly busyWebhooks = new Set<string>();
  blobs: BlobStore | null;
  oauthClients: OAuthClients;
  providerFetch: typeof fetch;
  providerSending: boolean;
  smtpConnections: SmtpConnectionOptions;
  scanner: Scanner | null;
  constructor(options: PostgresStoreOptions = {}) {
    assertKnownOptions(options, ['connectionString', 'pool', 'maxPendingJobs', 'maxAttempts', 'smtpTransport', 'domainResolver', 'retryWindowMs', 'limits', 'encryption', 'webhook', 'webhookDestinations', 'attachmentStore', 'oauth', 'providerFetch', 'providerSending', 'smtpConnections', 'scanner'], 'PostgresStore');
    if (options.providerSending !== undefined && typeof options.providerSending !== 'boolean') throw new TypeError('providerSending must be a boolean');
    const { connectionString, pool, maxPendingJobs = 1000, maxAttempts = DEFAULT_MAX_ATTEMPTS, smtpTransport = null, domainResolver = { resolveTxt }, retryWindowMs = DEFAULT_RETRY_WINDOW_MS, limits, encryption, webhook = null } = options;
    if (!pool && (typeof connectionString !== 'string' || !connectionString)) throw new TypeError('connectionString or pool is required');
    assertInteger('maxPendingJobs', maxPendingJobs, 1, 100_000);
    assertInteger('maxAttempts', maxAttempts, 1, 100);
    assertInteger('retryWindowMs', retryWindowMs, 60_000, 30 * 24 * 60 * 60 * 1000);
    this.pool = pool ?? new Pool({ connectionString, max: 10, application_name: 'postry-store' });
    this.ownsPool = !pool;
    this.onPoolError = () => {};
    this.pool.on('error', this.onPoolError);
    this.pool.on('connect', (client: PoolClient) => client.on('error', this.onPoolError));
    this.maxPendingJobs = maxPendingJobs;
    this.maxAttempts = maxAttempts;
    this.retryWindowMs = retryWindowMs;
    this.queue = new PostgresQueue({ pool: this.pool, maxAttempts });
    this.listeners = new Set();
    this.workers = new Set();
    if (smtpTransport !== null && (!smtpTransport || (!smtpTransport.direct && typeof smtpTransport.host !== 'string'))) {
      throw new TypeError('smtpTransport.host is required unless direct MX delivery is enabled');
    }
    this.smtpTransport = smtpTransport;
    this.domainResolver = domainResolver;
    this.limits = normalizeLimits(limits);
    this.vault = createVault(encryption);
    this.blobs = options.attachmentStore ?? null;
    this.oauthClients = validateOAuthClients(options.oauth);
    this.providerFetch = options.providerFetch ?? fetch;
    this.providerSending = options.providerSending === true;
    this.smtpConnections = validateSmtpOptions(options.smtpConnections);
    this.scanner = validateScanner(options.scanner);
    this.revalidatedAt = 0;
    this.webhook = validateWebhook(webhook);
    this.webhookDestinations = options.webhookDestinations;
    audit(this, auditOps.auditSink(this));
  }
  migrate(...args: Args<typeof maintenanceOps.migrate>) { return maintenanceOps.migrate(this, ...args); }
  createTenant(...args: Args<typeof accountsOps.createTenant>) { return accountsOps.createTenant(this, ...args); }
  createProject(...args: Args<typeof accountsOps.createProject>) { return accountsOps.createProject(this, ...args); }
  createApiKey(...args: Args<typeof accountsOps.createApiKey>) { return accountsOps.createApiKey(this, ...args); }
  rotateApiKey(...args: Args<typeof accountsOps.rotateApiKey>) { return accountsOps.rotateApiKey(this, ...args); }
  deleteMailbox(...args: Args<typeof mailboxesOps.deleteMailbox>) { return mailboxesOps.deleteMailbox(this, ...args); }
  deleteAlias(...args: Args<typeof mailboxesOps.deleteAlias>) { return mailboxesOps.deleteAlias(this, ...args); }
  deleteDomain(...args: Args<typeof domainsOps.deleteDomain>) { return domainsOps.deleteDomain(this, ...args); }
  deleteDraft(...args: Args<typeof contentOps.deleteDraft>) { return contentOps.deleteDraft(this, ...args); }
  deleteTemplate(...args: Args<typeof templatesOps.deleteTemplate>) { return templatesOps.deleteTemplate(this, ...args); }
  purge(...args: Args<typeof maintenanceOps.purge>) { return maintenanceOps.purge(this, ...args); }
  exportProject(...args: Args<typeof maintenanceOps.exportProject>) { return maintenanceOps.exportProject(this, ...args); }
  reencrypt(...args: Args<typeof maintenanceOps.reencrypt>) { return maintenanceOps.reencrypt(this, ...args); }
  revalidateDomains(...args: Args<typeof domainsOps.revalidateDomains>) { return domainsOps.revalidateDomains(this, ...args); }
  createDomain(...args: Args<typeof domainsOps.createDomain>) { return domainsOps.createDomain(this, ...args); }
  verifyDomain(...args: Args<typeof domainsOps.verifyDomain>) { return domainsOps.verifyDomain(this, ...args); }
  listDomains(...args: Args<typeof domainsOps.listDomains>) { return domainsOps.listDomains(this, ...args); }
  revokeApiKey(...args: Args<typeof accountsOps.revokeApiKey>) { return accountsOps.revokeApiKey(this, ...args); }
  createMailbox(...args: Args<typeof mailboxesOps.createMailbox>) { return mailboxesOps.createMailbox(this, ...args); }
  listMailboxes(...args: Args<typeof mailboxesOps.listMailboxes>) { return mailboxesOps.listMailboxes(this, ...args); }
  createAlias(...args: Args<typeof mailboxesOps.createAlias>) { return mailboxesOps.createAlias(this, ...args); }
  saveDraft(...args: Args<typeof contentOps.saveDraft>) { return contentOps.saveDraft(this, ...args); }
  getDraft(...args: Args<typeof contentOps.getDraft>) { return contentOps.getDraft(this, ...args); }
  listDrafts(...args: Args<typeof contentOps.listDrafts>) { return contentOps.listDrafts(this, ...args); }
  sendDraft(...args: Args<typeof contentOps.sendDraft>) { return contentOps.sendDraft(this, ...args); }
  saveTemplate(...args: Args<typeof templatesOps.saveTemplate>) { return templatesOps.saveTemplate(this, ...args); }
  listTemplateVersions(...args: Args<typeof templatesOps.listTemplateVersions>) { return templatesOps.listTemplateVersions(this, ...args); }
  renderTemplate(...args: Args<typeof templatesOps.renderTemplate>) { return templatesOps.renderTemplate(this, ...args); }
  storeInbound(...args: Args<typeof inboundOps.storeInbound>) { return inboundOps.storeInbound(this, ...args); }
  listenSmtp(...args: Args<typeof inboundOps.listenSmtp>) { return inboundOps.listenSmtp(this, ...args); }
  // Ports 587 (STARTTLS) and 465 (implicitTls) are the caller's choice; the password is a key or user token.
  listenSubmission(options: SubmissionListenOptions = {}) {
    return startSubmission({ ...options, allowRemote: false, listeners: this.listeners, send: (input) => this.send(input),
      authorize: async (secret, ip) => {
        const owner = await authenticate(this, secret, 'send', true);
        return Boolean(owner) && ipAllowed(owner!.restrictions ?? {}, ip);
      } });
  }
  startWorker(...args: Args<typeof queueOps.startWorker>) { return queueOps.startWorker(this, ...args); }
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
  listAuditEvents(...args: Args<typeof auditOps.listAuditEvents>) { return auditOps.listAuditEvents(this, ...args); }
  listKeys(...args: Args<typeof operationsOps.listKeys>) { return operationsOps.listKeys(this, ...args); }
  issueKey(...args: Args<typeof operationsOps.issueKey>) { return operationsOps.issueKey(this, ...args); }
  rotateKey(...args: Args<typeof operationsOps.rotateKey>) { return operationsOps.rotateKey(this, ...args); }
  revokeKey(...args: Args<typeof operationsOps.revokeKey>) { return operationsOps.revokeKey(this, ...args); }
  listDeliveries(...args: Args<typeof operationsOps.listDeliveries>) { return operationsOps.listDeliveries(this, ...args); }
  metrics(...args: Args<typeof operationsOps.metrics>) { return operationsOps.metrics(this, ...args); }
  ready(...args: Args<typeof operationsOps.ready>) { return operationsOps.ready(this, ...args); }
  listEvents(...args: Args<typeof eventsOps.listEvents>) { return eventsOps.listEvents(this, ...args); }
  send(...args: Args<typeof messagesOps.send>) { return messagesOps.send(this, ...args); }
  listMessages(...args: Args<typeof messagesOps.listMessages>) { return messagesOps.listMessages(this, ...args); }
  getMessage(...args: Args<typeof messagesOps.getMessage>) { return messagesOps.getMessage(this, ...args); }
  claimMessage(...args: Args<typeof queueOps.claimMessage>) { return queueOps.claimMessage(this, ...args); }
  deliverNext(...args: Args<typeof deliveryOps.deliverNext>) { return deliveryOps.deliverNext(this, ...args); }
  deliverClaimed(...args: Args<typeof deliveryOps.deliverClaimed>) { return deliveryOps.deliverClaimed(this, ...args); }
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
  completeMessage(...args: Args<typeof queueOps.completeMessage>) { return queueOps.completeMessage(this, ...args); }
  failMessage(...args: Args<typeof queueOps.failMessage>) { return queueOps.failMessage(this, ...args); }
  dispatchEvents(...args: Args<typeof eventsOps.dispatchEvents>) { return eventsOps.dispatchEvents(this, ...args); }
  queueStats(...args: Args<typeof queueOps.queueStats>) { return queueOps.queueStats(this, ...args); }
  listenApi({ host = '127.0.0.1', port = 0, maxAuthFailuresPerMinute }: HttpListenOptions = {}) {
    if (!['127.0.0.1', '::1', 'localhost'].includes(host)) throw new Error('PostgreSQL API can only bind to loopback in this release');
    const server = createApiServer(this, { mode: 'postgres', maxAuthFailuresPerMinute, authorize: async (apiKey, ip) => {
      const key = await authenticate(this, apiKey, undefined, true);
      return Boolean(key) && ipAllowed(key!.restrictions ?? {}, ip);
    } });
    return listenServer(server, { host, port }, this.listeners);
  }
  listen(options?: HttpListenOptions) { return this.listenApi(options); }
  close() {
    // A pool can only be ended once; a second close waits for the first.
    this.closing ??= (async () => {
      await Promise.all([...this.workers].map((worker) => worker.close()));
      await Promise.all([...this.listeners].map((close) => close()));
      this.pool.removeListener('error', this.onPoolError);
      if (this.ownsPool) await this.pool.end();
    })();
    return this.closing;
  }
}
