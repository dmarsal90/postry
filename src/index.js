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
export class Postry {
    static async create(options = {}) {
        const config = validateConfig(options);
        const oauthClients = validateOAuthClients(options.oauth);
        const dataDir = resolve(config.dataDir);
        mkdirSync(dataDir, { recursive: true, mode: 0o700 });
        const databasePath = resolve(dataDir, config.databaseFile);
        const db = new DatabaseSync(databasePath, { enableForeignKeyConstraints: true });
        const rows = db;
        migrateSqlite(db);
        // SQLite's own lower() only folds ASCII; search must treat every alphabet alike.
        db.function('casefold', { deterministic: true }, (value) => (typeof value === 'string' ? value.toLowerCase() : null));
        for (const file of [databasePath, `${databasePath}-wal`, `${databasePath}-shm`]) {
            try {
                if (existsSync(file))
                    chmodSync(file, 0o600);
            }
            catch { /* platform may not support POSIX modes */ }
        }
        return new Postry(rows, dataDir, databasePath, { maxPendingJobs: config.maxPendingJobs, smtpTransport: options.smtpTransport ?? null,
            webhook: options.webhook ?? null, webhookDestinations: options.webhookDestinations ?? {}, limits: options.limits, encryption: options.encryption, allowPublicSmtp: options.allowPublicSmtp === true, domainResolver: options.domainResolver ?? { resolveTxt }, oauthClients, providerFetch: options.providerFetch ?? fetch, providerSending: options.providerSending === true, smtpConnections: validateSmtpOptions(options.smtpConnections), scanner: validateScanner(options.scanner) });
    }
    static async restore({ backupPath, dataDir, sha256, encryptionKey, ...options } = {}) {
        if (typeof backupPath !== 'string' || !backupPath || typeof dataDir !== 'string' || !dataDir)
            throw new TypeError('backupPath and dataDir are required');
        // A bad option must not leave a half-restored directory behind.
        validateConfig({ ...options, dataDir });
        const source = resolve(backupPath);
        const targetDir = resolve(dataDir);
        const target = resolve(targetDir, options.databaseFile ?? 'postry.sqlite');
        if (!existsSync(source))
            throw Object.assign(new Error('backup file not found'), { code: 'ENOENT' });
        if (sha256 !== undefined && await fileSha256(source) !== sha256)
            throw new Error('backup checksum does not match');
        // A leftover journal from another database would be replayed over the restored copy.
        if (['-wal', '-shm', '-journal'].some((suffix) => existsSync(`${target}${suffix}`)))
            throw Object.assign(new Error('destination has leftover journal files'), { code: 'EEXIST' });
        // An encrypted backup is opened beside the destination and only used once it proves to be untouched.
        const sealed = isArchive(source);
        if (sealed !== (encryptionKey !== undefined))
            throw new Error(sealed ? 'backup is encrypted: an encryption key is required' : 'backup is not encrypted');
        if (!sealed)
            return Postry.#restoreFrom(source, `${source}.attachments`, targetDir, target, options);
        assertBackupKey(encryptionKey);
        mkdirSync(dirname(targetDir), { recursive: true });
        const staging = mkdtempSync(join(dirname(targetDir), '.restore-'));
        try {
            openArchive(source, staging, encryptionKey);
            return Postry.#restoreFrom(join(staging, 'database'), join(staging, 'attachments'), targetDir, target, options);
        }
        finally {
            rmSync(staging, { recursive: true, force: true });
        }
    }
    static #restoreFrom(database, attachments, targetDir, target, options) {
        const backupDb = new DatabaseSync(database, { readOnly: true });
        try {
            const integrity = backupDb.prepare('PRAGMA integrity_check').all();
            if (integrity.length !== 1 || integrity[0].integrity_check !== 'ok')
                throw new Error('backup integrity check failed');
        }
        finally {
            backupDb.close();
        }
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        // Attachment files travel beside the backup; each one is checked against its row when it is read.
        if (existsSync(attachments))
            cpSync(attachments, join(targetDir, 'attachments'), { recursive: true, errorOnExist: true, force: false });
        copyFileSync(database, target, constants.COPYFILE_EXCL);
        try {
            chmodSync(target, 0o600);
        }
        catch { /* platform may not support POSIX modes */ }
        return Postry.create({ ...options, dataDir: targetDir, databaseFile: options.databaseFile ?? 'postry.sqlite' });
    }
    db;
    dataDir;
    databasePath;
    blobs;
    limits;
    vault;
    revalidatedAt;
    dsnSecret;
    oauthClients;
    providerFetch;
    providerSending;
    smtpConnections;
    scanner;
    maxPendingJobs;
    retryWindowMs;
    smtpTransport;
    webhook;
    webhookDestinations;
    busyWebhooks = new Set();
    dispatchingEvents;
    allowPublicSmtp;
    domainResolver;
    closed;
    listeners;
    workers;
    constructor(db, dataDir, databasePath, { maxPendingJobs, smtpTransport, webhook, webhookDestinations, allowPublicSmtp, domainResolver, limits, encryption, oauthClients, providerFetch, providerSending, smtpConnections, scanner }) {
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
        if (!Number.isInteger(this.retryWindowMs) || this.retryWindowMs < 60_000 || this.retryWindowMs > 30 * 24 * 60 * 60 * 1000)
            throw new RangeError('smtpTransport.retryWindowMs must be from 60000 to 2592000000');
        if (smtpTransport !== null && (!smtpTransport || (!smtpTransport.direct && typeof smtpTransport.host !== 'string')))
            throw new TypeError('smtpTransport.host is required unless direct MX delivery is enabled');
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
    createTenant(...args) { return accountsOps.createTenant(this, ...args); }
    createProject(...args) { return accountsOps.createProject(this, ...args); }
    createApiKey(...args) { return accountsOps.createApiKey(this, ...args); }
    rotateApiKey(...args) { return accountsOps.rotateApiKey(this, ...args); }
    createDomain(...args) { return domainsOps.createDomain(this, ...args); }
    verifyDomain(...args) { return domainsOps.verifyDomain(this, ...args); }
    listDomains(...args) { return domainsOps.listDomains(this, ...args); }
    revokeApiKey(...args) { return accountsOps.revokeApiKey(this, ...args); }
    deleteMailbox(...args) { return mailboxesOps.deleteMailbox(this, ...args); }
    deleteAlias(...args) { return mailboxesOps.deleteAlias(this, ...args); }
    deleteDomain(...args) { return domainsOps.deleteDomain(this, ...args); }
    deleteDraft(...args) { return contentOps.deleteDraft(this, ...args); }
    deleteTemplate(...args) { return templatesOps.deleteTemplate(this, ...args); }
    purge(...args) { return maintenanceOps.purge(this, ...args); }
    reencrypt(...args) { return maintenanceOps.reencrypt(this, ...args); }
    revalidateDomains(...args) { return domainsOps.revalidateDomains(this, ...args); }
    createMailbox(...args) { return mailboxesOps.createMailbox(this, ...args); }
    listMailboxes(...args) { return mailboxesOps.listMailboxes(this, ...args); }
    createAlias(...args) { return mailboxesOps.createAlias(this, ...args); }
    saveDraft(...args) { return contentOps.saveDraft(this, ...args); }
    listDrafts(...args) { return contentOps.listDrafts(this, ...args); }
    getDraft(...args) { return contentOps.getDraft(this, ...args); }
    getMessage(...args) { return messagesOps.getMessage(this, ...args); }
    sendDraft(...args) { return contentOps.sendDraft(this, ...args); }
    saveTemplate(...args) { return templatesOps.saveTemplate(this, ...args); }
    listTemplateVersions(...args) { return templatesOps.listTemplateVersions(this, ...args); }
    renderTemplate(...args) { return templatesOps.renderTemplate(this, ...args); }
    send(...args) { return messagesOps.send(this, ...args); }
    claimJob(...args) { return queueOps.claimJob(this, ...args); }
    completeJob(...args) { return queueOps.completeJob(this, ...args); }
    failJob(...args) { return queueOps.failJob(this, ...args); }
    processNext(...args) { return queueOps.processNext(this, ...args); }
    deliverNext(...args) { return deliveryOps.deliverNext(this, ...args); }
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
    startWorker(...args) { return queueOps.startWorker(this, ...args); }
    queueStats(...args) { return queueOps.queueStats(this, ...args); }
    listAuditEvents(...args) { return auditOps.listAuditEvents(this, ...args); }
    listKeys(...args) { return operationsOps.listKeys(this, ...args); }
    issueKey(...args) { return operationsOps.issueKey(this, ...args); }
    rotateKey(...args) { return operationsOps.rotateKey(this, ...args); }
    revokeKey(...args) { return operationsOps.revokeKey(this, ...args); }
    listDeliveries(...args) { return operationsOps.listDeliveries(this, ...args); }
    metrics(...args) { return operationsOps.metrics(this, ...args); }
    ready(...args) { return operationsOps.ready(this, ...args); }
    listEvents(...args) { return eventsOps.listEvents(this, ...args); }
    dispatchEvents(...args) { return eventsOps.dispatchEvents(this, ...args); }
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
    listMessages(...args) { return messagesOps.listMessages(this, ...args); }
    listen({ host = '127.0.0.1', port = 0, maxAuthFailuresPerMinute } = {}) {
        assertOpen(this);
        if (!['127.0.0.1', '::1', 'localhost'].includes(host))
            throw new Error('HTTP API can only bind to loopback in this release');
        const server = createApiServer(this, { mode: 'local', maxAuthFailuresPerMinute, authorize: (apiKey, ip) => {
                const key = authenticate(this, apiKey, undefined, true);
                return Boolean(key) && ipAllowed(restrictionsOf(key), ip);
            } });
        return listenServer(server, { host, port }, this.listeners);
    }
    listenSmtp(...args) { return inboundOps.listenSmtp(this, ...args); }
    // Ports 587 (STARTTLS) and 465 (implicitTls) are the caller's choice; the password is a key or user token.
    listenSubmission(options = {}) {
        assertOpen(this);
        return startSubmission({ ...options, allowRemote: this.allowPublicSmtp, listeners: this.listeners, send: (input) => this.send(input),
            authorize: (secret, ip) => {
                const owner = authenticate(this, secret, 'send', true);
                return Boolean(owner) && ipAllowed(restrictionsOf(owner), ip);
            } });
    }
    backup(...args) { return maintenanceOps.backup(this, ...args); }
    exportProject(...args) { return maintenanceOps.exportProject(this, ...args); }
    async close() {
        if (this.closed)
            return;
        await Promise.all([...this.workers].map((worker) => worker.close()));
        this.closed = true;
        await Promise.all([...this.listeners].map((listenerClose) => listenerClose()));
        this.listeners.clear();
        this.db.close();
    }
}
