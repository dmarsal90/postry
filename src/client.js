const page = (limit, before, beforeId) => new URLSearchParams({ limit: String(limit), ...(before ? { before } : {}), ...(beforeId ? { beforeId } : {}) });
export class PostryClient {
    baseUrl;
    apiKey;
    fetchImpl;
    timeoutMs;
    constructor({ baseUrl = 'http://127.0.0.1:3000', apiKey, fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
        if (typeof apiKey !== 'string' || !apiKey)
            throw new TypeError('apiKey is required');
        const url = new URL(baseUrl);
        if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '::1', 'localhost'].includes(url.hostname))) {
            throw new TypeError('HTTP is allowed only for loopback; use HTTPS for remote API');
        }
        this.baseUrl = url;
        this.apiKey = apiKey;
        this.fetchImpl = fetchImpl;
        this.timeoutMs = timeoutMs;
    }
    async #request(path, options = {}) {
        const response = await this.fetchImpl(new URL(path, this.baseUrl), {
            ...options,
            headers: { authorization: `Bearer ${this.apiKey}`, ...(options.headers ?? {}) },
            signal: AbortSignal.timeout(this.timeoutMs),
        });
        const body = await response.json();
        if (!response.ok) {
            throw Object.assign(new Error(body?.error?.message ?? `HTTP ${response.status}`), { status: response.status, code: body?.error?.code });
        }
        return body;
    }
    send(message, { idempotencyKey } = {}) {
        return this.#request('/api/v1/messages', {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...(idempotencyKey ? { 'idempotency-key': idempotencyKey } : {}) },
            body: JSON.stringify(message),
        });
    }
    createDomain(domain) {
        return this.#request('/api/v1/domains', {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ domain }),
        });
    }
    verifyDomain(domain) {
        return this.#request(`/api/v1/domains/${encodeURIComponent(domain)}/verify`, { method: 'POST' });
    }
    listDomains() {
        return this.#request('/api/v1/domains');
    }
    getMessage(id) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}`);
    }
    listMessageEvents(id, { limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/events?${page(limit, before, beforeId)}`);
    }
    listDeliveries({ limit = 50, before, beforeId, status } = {}) {
        return this.#request(`/api/v1/deliveries?${page(limit, before, beforeId)}${status ? `&status=${encodeURIComponent(status)}` : ''}`);
    }
    createWebhook(url) {
        return this.#request('/api/v1/webhooks', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url }) });
    }
    listWebhooks() {
        return this.#request('/api/v1/webhooks');
    }
    rotateWebhookSecret(id) {
        return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
    }
    deleteWebhook(id) {
        return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
    }
    listWebhookDeliveries(id, { limit = 50, before, beforeId, status } = {}) {
        return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}/deliveries?${page(limit, before, beforeId)}${status ? `&status=${encodeURIComponent(status)}` : ''}`);
    }
    retryWebhookDelivery(id, eventId) {
        return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}/deliveries/${encodeURIComponent(eventId)}/retry`, { method: 'POST' });
    }
    listKeys({ limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/keys?${page(limit, before, beforeId)}`);
    }
    createKey(input) {
        return this.#request('/api/v1/keys', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
    }
    rotateKey(id) {
        return this.#request(`/api/v1/keys/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
    }
    revokeKey(id) {
        return this.#delete('keys', id);
    }
    listMessages({ limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/messages?${page(limit, before, beforeId)}`);
    }
    createMailbox(address) {
        return this.#request('/api/v1/mailboxes', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ address }),
        });
    }
    listMailboxes({ limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/mailboxes?${page(limit, before, beforeId)}`);
    }
    createMailboxAlias(mailboxId, address) {
        return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/aliases`, {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address }),
        });
    }
    listMailboxMessages(mailboxId, { limit = 50, before, beforeId, ...filters } = {}) {
        const wanted = Object.entries(filters).flatMap(([name, value]) => (value === undefined ? [] : [`&${name}=${encodeURIComponent(String(value))}`])).join('');
        return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/messages?${page(limit, before, beforeId)}${wanted}`);
    }
    // Trades an email and password for a user token; build the client for that user with the token.
    static signIn(options, credentials) {
        return new PostryClient({ ...options, apiKey: 'none' }).#request('/api/v1/sessions', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(credentials) });
    }
    signOut() {
        return this.#request('/api/v1/sessions', { method: 'DELETE' });
    }
    listRules() {
        return this.#request('/api/v1/rules');
    }
    createRule(input) {
        return this.#request('/api/v1/rules', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
    }
    deleteRule(id) {
        return this.#request(`/api/v1/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
    }
    listDomainRouting() {
        return this.#request('/api/v1/domain-routing');
    }
    setDomainRouting(input) {
        return this.#request('/api/v1/domain-routing', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
    }
    listForwardings() {
        return this.#request('/api/v1/forwardings');
    }
    createForwarding(input) {
        return this.#request('/api/v1/forwardings', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
    }
    confirmForwarding(id, code) {
        return this.#request(`/api/v1/forwardings/${encodeURIComponent(id)}/confirm`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
    }
    deleteForwarding(id) {
        return this.#request(`/api/v1/forwardings/${encodeURIComponent(id)}`, { method: 'DELETE' });
    }
    releaseMessage(id) {
        return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}/release`, { method: 'POST' });
    }
    listFolders(mailboxId) {
        return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/folders`);
    }
    getInboundMessage(id) {
        return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}`);
    }
    updateInboundMessage(id, changes) {
        return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}`, { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify(changes) });
    }
    replyToMessage(id, reply) {
        return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}/reply`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(reply) });
    }
    forwardMessage(id, forward) {
        return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}/forward`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(forward) });
    }
    listThreads(mailboxId, { limit = 50 } = {}) {
        return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/threads?limit=${encodeURIComponent(limit)}`);
    }
    saveDraft(draft) {
        return this.#request('/api/v1/drafts', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(draft) });
    }
    listDrafts({ limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/drafts?${page(limit, before, beforeId)}`);
    }
    sendDraft(id, { idempotencyKey } = {}) {
        return this.#request(`/api/v1/drafts/${encodeURIComponent(id)}/send`, {
            method: 'POST', ...(idempotencyKey ? { headers: { 'idempotency-key': idempotencyKey } } : {}),
        });
    }
    saveTemplate(template) {
        return this.#request('/api/v1/templates', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(template) });
    }
    renderTemplate(name, variables = {}) {
        return this.#request(`/api/v1/templates/${encodeURIComponent(name)}/render`, {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ variables }),
        });
    }
    queueStats() {
        return this.#request('/api/v1/queue');
    }
    listAuditEvents({ limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/audit-events?${page(limit, before, beforeId)}`);
    }
    listEvents({ limit = 50, before, beforeId } = {}) {
        return this.#request(`/api/v1/events?${page(limit, before, beforeId)}`);
    }
    #delete(kind, id) {
        return this.#request(`/api/v1/${kind}/${encodeURIComponent(id)}`, { method: 'DELETE' });
    }
    deleteMailbox(id) { return this.#delete('mailboxes', id); }
    deleteAlias(id) { return this.#delete('aliases', id); }
    deleteDomain(domain) { return this.#delete('domains', domain); }
    deleteDraft(id) { return this.#delete('drafts', id); }
    deleteTemplate(name) { return this.#delete('templates', name); }
    purge(before) {
        return this.#request('/api/v1/purge', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ before }) });
    }
    replayMessage(id) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/replay`, { method: 'POST' });
    }
    listSuppressions() {
        return this.#request('/api/v1/suppressions');
    }
    addSuppression(address, reason) {
        return this.#request('/api/v1/suppressions', {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address, reason }),
        });
    }
    removeSuppression(address) {
        return this.#request(`/api/v1/suppressions/${encodeURIComponent(address)}`, { method: 'DELETE' });
    }
    listTemplateVersions(name) {
        return this.#request(`/api/v1/templates/${encodeURIComponent(name)}/versions`);
    }
    startConnection(provider, redirectUri) {
        return this.#request('/api/v1/connections', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ provider, redirectUri }) });
    }
    addImapConnection(connection) {
        return this.#request('/api/v1/connections/imap', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(connection) });
    }
    syncConnection(id, limit) {
        return this.#request(`/api/v1/connections/${encodeURIComponent(id)}/sync`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ limit }) });
    }
    addSmtpConnection(connection) {
        return this.#request('/api/v1/connections/smtp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(connection) });
    }
    completeConnection(state, code) {
        return this.#request('/api/v1/connections/complete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ state, code }) });
    }
    listConnections() {
        return this.#request('/api/v1/connections');
    }
    verifyConnection(id) {
        return this.#request(`/api/v1/connections/${encodeURIComponent(id)}/verify`, { method: 'POST' });
    }
    removeConnection(id) {
        return this.#delete('connections', id);
    }
    listAttachments(id) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/attachments`);
    }
    getAttachment(id, index) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/attachments/${encodeURIComponent(index)}`);
    }
    cancelMessage(id) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
    }
    resolveDelivery(id, action) {
        return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/resolve`, {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ action }),
        });
    }
}
