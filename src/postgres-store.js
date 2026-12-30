import { resolveTxt } from 'node:dns/promises';
import { Pool } from 'pg';
import { normalizeLimits, ipAllowed } from './access.js';
import { DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_WINDOW_MS } from './delivery.js';
import { startSubmission } from './inbound-smtp.js';
import { createApiServer, listenServer } from './http-api.js';
import { PostgresQueue } from './postgres-queue.js';
import { createVault } from './vault.js';
import { assertKnownOptions } from './rules.js';
import { validateWebhook } from './webhook.js';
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
export class PostgresStore {
    dsnSecret;
    pool;
    ownsPool;
    onPoolError;
    maxPendingJobs;
    maxAttempts;
    retryWindowMs;
    queue;
    listeners;
    workers;
    smtpTransport;
    closing;
    domainResolver;
    limits;
    vault;
    revalidatedAt;
    webhook;
    webhookDestinations;
    busyWebhooks = new Set();
    blobs;
    oauthClients;
    providerFetch;
    providerSending;
    smtpConnections;
    scanner;
    constructor(options = {}) {
        assertKnownOptions(options, ['connectionString', 'pool', 'maxPendingJobs', 'maxAttempts', 'smtpTransport', 'domainResolver', 'retryWindowMs', 'limits', 'encryption', 'webhook', 'webhookDestinations', 'attachmentStore', 'oauth', 'providerFetch', 'providerSending', 'smtpConnections', 'scanner'], 'PostgresStore');
        if (options.providerSending !== undefined && typeof options.providerSending !== 'boolean')
            throw new TypeError('providerSending must be a boolean');
        const { connectionString, pool, maxPendingJobs = 1000, maxAttempts = DEFAULT_MAX_ATTEMPTS, smtpTransport = null, domainResolver = { resolveTxt }, retryWindowMs = DEFAULT_RETRY_WINDOW_MS, limits, encryption, webhook = null } = options;
        if (!pool && (typeof connectionString !== 'string' || !connectionString))
            throw new TypeError('connectionString or pool is required');
        assertInteger('maxPendingJobs', maxPendingJobs, 1, 100_000);
        assertInteger('maxAttempts', maxAttempts, 1, 100);
        assertInteger('retryWindowMs', retryWindowMs, 60_000, 30 * 24 * 60 * 60 * 1000);
        this.pool = pool ?? new Pool({ connectionString, max: 10, application_name: 'postry-store' });
        this.ownsPool = !pool;
        this.onPoolError = () => { };
        this.pool.on('error', this.onPoolError);
        this.pool.on('connect', (client) => client.on('error', this.onPoolError));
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
    migrate(...args) { return maintenanceOps.migrate(this, ...args); }
    createTenant(...args) { return accountsOps.createTenant(this, ...args); }
    createProject(...args) { return accountsOps.createProject(this, ...args); }
    createApiKey(...args) { return accountsOps.createApiKey(this, ...args); }
    rotateApiKey(...args) { return accountsOps.rotateApiKey(this, ...args); }
    deleteMailbox(...args) { return mailboxesOps.deleteMailbox(this, ...args); }
    deleteAlias(...args) { return mailboxesOps.deleteAlias(this, ...args); }
    deleteDomain(...args) { return domainsOps.deleteDomain(this, ...args); }
    deleteDraft(...args) { return contentOps.deleteDraft(this, ...args); }
    deleteTemplate(...args) { return templatesOps.deleteTemplate(this, ...args); }
    purge(...args) { return maintenanceOps.purge(this, ...args); }
    exportProject(...args) { return maintenanceOps.exportProject(this, ...args); }
    reencrypt(...args) { return maintenanceOps.reencrypt(this, ...args); }
    revalidateDomains(...args) { return domainsOps.revalidateDomains(this, ...args); }
    createDomain(...args) { return domainsOps.createDomain(this, ...args); }
    verifyDomain(...args) { return domainsOps.verifyDomain(this, ...args); }
    listDomains(...args) { return domainsOps.listDomains(this, ...args); }
    revokeApiKey(...args) { return accountsOps.revokeApiKey(this, ...args); }
    createMailbox(...args) { return mailboxesOps.createMailbox(this, ...args); }
    listMailboxes(...args) { return mailboxesOps.listMailboxes(this, ...args); }
    createAlias(...args) { return mailboxesOps.createAlias(this, ...args); }
    saveDraft(...args) { return contentOps.saveDraft(this, ...args); }
    getDraft(...args) { return contentOps.getDraft(this, ...args); }
    listDrafts(...args) { return contentOps.listDrafts(this, ...args); }
    sendDraft(...args) { return contentOps.sendDraft(this, ...args); }
    saveTemplate(...args) { return templatesOps.saveTemplate(this, ...args); }
    listTemplateVersions(...args) { return templatesOps.listTemplateVersions(this, ...args); }
    renderTemplate(...args) { return templatesOps.renderTemplate(this, ...args); }
    storeInbound(...args) { return inboundOps.storeInbound(this, ...args); }
    listenSmtp(...args) { return inboundOps.listenSmtp(this, ...args); }
    // Ports 587 (STARTTLS) and 465 (implicitTls) are the caller's choice; the password is a key or user token.
    listenSubmission(options = {}) {
        return startSubmission({ ...options, allowRemote: false, listeners: this.listeners, send: (input) => this.send(input),
            authorize: async (secret, ip) => {
                const owner = await authenticate(this, secret, 'send', true);
                return Boolean(owner) && ipAllowed(owner.restrictions ?? {}, ip);
            } });
    }
    startWorker(...args) { return queueOps.startWorker(this, ...args); }
    createUser(...args) { return userOps.createUser(this, ...args); }
    listUsers(...args) { return userOps.listUsers(this, ...args); }
    deleteUser(...args) { return userOps.deleteUser(this, ...args); }
    setPassword(...args) { return userOps.setPassword(this, ...args); }
    setMembership(...args) { return userOps.setMembership(this, ...args); }
    setMailboxAccess(...args) { return userOps.setMailboxAccess(this, ...args); }
    createUserToken(...args) { return userOps.createUserToken(this, ...args); }
    revokeUserTokens(...args) { return userOps.revokeUserTokens(this, ...args); }
    signIn(...args) { return userOps.signIn(this, ...args); }
    signOut(...args) { return userOps.signOut(this, ...args); }
    createRule(...args) { return routingOps.createRule(this, ...args); }
    listRules(...args) { return routingOps.listRules(this, ...args); }
    deleteRule(...args) { return routingOps.deleteRule(this, ...args); }
    setDomainRouting(...args) { return routingOps.setDomainRouting(this, ...args); }
    listDomainRouting(...args) { return routingOps.listDomainRouting(this, ...args); }
    releaseMessage(...args) { return routingOps.releaseMessage(this, ...args); }
    createWebhook(...args) { return webhooksOps.createWebhook(this, ...args); }
    listWebhooks(...args) { return webhooksOps.listWebhooks(this, ...args); }
    rotateWebhookSecret(...args) { return webhooksOps.rotateWebhookSecret(this, ...args); }
    deleteWebhook(...args) { return webhooksOps.deleteWebhook(this, ...args); }
    listWebhookDeliveries(...args) { return webhooksOps.listWebhookDeliveries(this, ...args); }
    retryWebhookDelivery(...args) { return webhooksOps.retryWebhookDelivery(this, ...args); }
    createForwarding(...args) { return forwardingOps.createForwarding(this, ...args); }
    confirmForwarding(...args) { return forwardingOps.confirmForwarding(this, ...args); }
    listForwardings(...args) { return forwardingOps.listForwardings(this, ...args); }
    deleteForwarding(...args) { return forwardingOps.deleteForwarding(this, ...args); }
    forwardPending(...args) { return forwardingOps.forwardPending(this, ...args); }
    listMailboxMessages(...args) { return readingOps.listMailboxMessages(this, ...args); }
    getInboundMessage(...args) { return readingOps.getInboundMessage(this, ...args); }
    updateInboundMessage(...args) { return readingOps.updateInboundMessage(this, ...args); }
    listFolders(...args) { return readingOps.listFolders(this, ...args); }
    replyToMessage(...args) { return readingOps.replyToMessage(this, ...args); }
    forwardMessage(...args) { return readingOps.forwardMessage(this, ...args); }
    listThreads(...args) { return mailboxesOps.listThreads(this, ...args); }
    listAuditEvents(...args) { return auditOps.listAuditEvents(this, ...args); }
    listKeys(...args) { return operationsOps.listKeys(this, ...args); }
    issueKey(...args) { return operationsOps.issueKey(this, ...args); }
    rotateKey(...args) { return operationsOps.rotateKey(this, ...args); }
    revokeKey(...args) { return operationsOps.revokeKey(this, ...args); }
    listDeliveries(...args) { return operationsOps.listDeliveries(this, ...args); }
    metrics(...args) { return operationsOps.metrics(this, ...args); }
    ready(...args) { return operationsOps.ready(this, ...args); }
    listEvents(...args) { return eventsOps.listEvents(this, ...args); }
    send(...args) { return messagesOps.send(this, ...args); }
    listMessages(...args) { return messagesOps.listMessages(this, ...args); }
    getMessage(...args) { return messagesOps.getMessage(this, ...args); }
    claimMessage(...args) { return queueOps.claimMessage(this, ...args); }
    deliverNext(...args) { return deliveryOps.deliverNext(this, ...args); }
    deliverClaimed(...args) { return deliveryOps.deliverClaimed(this, ...args); }
    replay(...args) { return messagesOps.replay(this, ...args); }
    addSuppression(...args) { return suppressionsOps.addSuppression(this, ...args); }
    listSuppressions(...args) { return suppressionsOps.listSuppressions(this, ...args); }
    removeSuppression(...args) { return suppressionsOps.removeSuppression(this, ...args); }
    startConnection(input) { return connectionOps.startConnection(environment(this), input); }
    completeConnection(input) { return connectionOps.completeConnection(environment(this), input); }
    listConnections(input) { return connectionOps.listConnections(environment(this), input); }
    verifyConnection(input) { return connectionOps.verifyConnection(environment(this), input); }
    removeConnection(input) { return connectionOps.removeConnection(environment(this), input); }
    addSmtpConnection(input) { return connectionOps.addSmtpConnection(environment(this), input); }
    addImapConnection(input) { return connectionOps.addImapConnection(environment(this), input); }
    syncConnection(input) { return connectionOps.syncConnection(environment(this), input); }
    listAttachments(...args) { return attachmentsOps.listAttachments(this, ...args); }
    getAttachment(...args) { return attachmentsOps.getAttachment(this, ...args); }
    cancel(...args) { return messagesOps.cancel(this, ...args); }
    resolveDelivery(...args) { return deliveryOps.resolveDelivery(this, ...args); }
    completeMessage(...args) { return queueOps.completeMessage(this, ...args); }
    failMessage(...args) { return queueOps.failMessage(this, ...args); }
    dispatchEvents(...args) { return eventsOps.dispatchEvents(this, ...args); }
    queueStats(...args) { return queueOps.queueStats(this, ...args); }
    listenApi({ host = '127.0.0.1', port = 0, maxAuthFailuresPerMinute } = {}) {
        if (!['127.0.0.1', '::1', 'localhost'].includes(host))
            throw new Error('PostgreSQL API can only bind to loopback in this release');
        const server = createApiServer(this, { mode: 'postgres', maxAuthFailuresPerMinute, authorize: async (apiKey, ip) => {
                const key = await authenticate(this, apiKey, undefined, true);
                return Boolean(key) && ipAllowed(key.restrictions ?? {}, ip);
            } });
        return listenServer(server, { host, port }, this.listeners);
    }
    listen(options) { return this.listenApi(options); }
    close() {
        // A pool can only be ended once; a second close waits for the first.
        this.closing ??= (async () => {
            await Promise.all([...this.workers].map((worker) => worker.close()));
            await Promise.all([...this.listeners].map((close) => close()));
            this.pool.removeListener('error', this.onPoolError);
            if (this.ownsPool)
                await this.pool.end();
        })();
        return this.closing;
    }
}
