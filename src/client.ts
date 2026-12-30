import type { CreateKeyInput, ForwardInput, ImapConnectionInput, InboundChanges, InboundFilters, ReplyInput, RoutingInput, RuleInput, SmtpConnectionInput } from '../types/common.js';
interface Page { limit?: number; before?: string; beforeId?: string }
interface ClientOptions { apiKey?: string; baseUrl?: string; fetchImpl?: typeof fetch; timeoutMs?: number }
type Message = Record<string, unknown>;

const page = (limit: number, before?: string, beforeId?: string) => new URLSearchParams({ limit: String(limit), ...(before ? { before } : {}), ...(beforeId ? { beforeId } : {}) });

export class PostryClient {
  baseUrl: URL;
  apiKey: string;
  fetchImpl: typeof fetch;
  timeoutMs: number;

  constructor({ baseUrl = 'http://127.0.0.1:3000', apiKey, fetchImpl = fetch, timeoutMs = 10_000 }: ClientOptions = {}) {
    if (typeof apiKey !== 'string' || !apiKey) throw new TypeError('apiKey is required');
    const url = new URL(baseUrl);
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['127.0.0.1', '::1', 'localhost'].includes(url.hostname))) {
      throw new TypeError('HTTP is allowed only for loopback; use HTTPS for remote API');
    }
    this.baseUrl = url;
    this.apiKey = apiKey;
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  async #request(path: string, options: { method?: string; headers?: Record<string, string>; body?: string } = {}): Promise<any> {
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

  send(message: Message, { idempotencyKey }: { idempotencyKey?: string } = {}) {
    return this.#request('/api/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(idempotencyKey ? { 'idempotency-key': idempotencyKey } : {}) },
      body: JSON.stringify(message),
    });
  }

  createDomain(domain: string) {
    return this.#request('/api/v1/domains', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ domain }),
    });
  }

  verifyDomain(domain: string) {
    return this.#request(`/api/v1/domains/${encodeURIComponent(domain)}/verify`, { method: 'POST' });
  }

  listDomains() {
    return this.#request('/api/v1/domains');
  }

  getMessage(id: string) {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}`);
  }

  listMessageEvents(id: string, { limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/events?${page(limit, before, beforeId)}`);
  }

  listDeliveries({ limit = 50, before, beforeId, status }: Page & { status?: string } = {}) {
    return this.#request(`/api/v1/deliveries?${page(limit, before, beforeId)}${status ? `&status=${encodeURIComponent(status)}` : ''}`);
  }

  createWebhook(url: string) {
    return this.#request('/api/v1/webhooks', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url }) });
  }

  listWebhooks() {
    return this.#request('/api/v1/webhooks');
  }

  rotateWebhookSecret(id: string) {
    return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
  }

  deleteWebhook(id: string) {
    return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  listWebhookDeliveries(id: string, { limit = 50, before, beforeId, status }: Page & { status?: string } = {}) {
    return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}/deliveries?${page(limit, before, beforeId)}${status ? `&status=${encodeURIComponent(status)}` : ''}`);
  }

  retryWebhookDelivery(id: string, eventId: string) {
    return this.#request(`/api/v1/webhooks/${encodeURIComponent(id)}/deliveries/${encodeURIComponent(eventId)}/retry`, { method: 'POST' });
  }

  listKeys({ limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/keys?${page(limit, before, beforeId)}`);
  }

  createKey(input: Omit<CreateKeyInput, 'apiKey'>) {
    return this.#request('/api/v1/keys', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
  }

  rotateKey(id: string) {
    return this.#request(`/api/v1/keys/${encodeURIComponent(id)}/rotate`, { method: 'POST' });
  }

  revokeKey(id: string) {
    return this.#delete('keys', id);
  }

  listMessages({ limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/messages?${page(limit, before, beforeId)}`);
  }

  createMailbox(address: string) {
    return this.#request('/api/v1/mailboxes', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ address }),
    });
  }

  listMailboxes({ limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/mailboxes?${page(limit, before, beforeId)}`);
  }

  createMailboxAlias(mailboxId: string, address: string) {
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/aliases`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address }),
    });
  }

  listMailboxMessages(mailboxId: string, { limit = 50, before, beforeId, ...filters }: Page & InboundFilters = {}) {
    const wanted = Object.entries(filters).flatMap(([name, value]) => (value === undefined ? [] : [`&${name}=${encodeURIComponent(String(value))}`])).join('');
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/messages?${page(limit, before, beforeId)}${wanted}`);
  }

  // Trades an email and password for a user token; build the client for that user with the token.
  static signIn(options: Omit<ClientOptions, 'apiKey'>, credentials: { projectId: string; email: string; password: string }) {
    return new PostryClient({ ...options, apiKey: 'none' }).#request('/api/v1/sessions', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(credentials) });
  }

  signOut() {
    return this.#request('/api/v1/sessions', { method: 'DELETE' });
  }

  listRules() {
    return this.#request('/api/v1/rules');
  }

  createRule(input: RuleInput & { mailboxId?: string }) {
    return this.#request('/api/v1/rules', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
  }

  deleteRule(id: string) {
    return this.#request(`/api/v1/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  listDomainRouting() {
    return this.#request('/api/v1/domain-routing');
  }

  setDomainRouting(input: Omit<RoutingInput, 'apiKey'>) {
    return this.#request('/api/v1/domain-routing', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
  }

  listForwardings() {
    return this.#request('/api/v1/forwardings');
  }

  createForwarding(input: { mailboxId: string; address: string }) {
    return this.#request('/api/v1/forwardings', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) });
  }

  confirmForwarding(id: string, code: string) {
    return this.#request(`/api/v1/forwardings/${encodeURIComponent(id)}/confirm`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ code }) });
  }

  deleteForwarding(id: string) {
    return this.#request(`/api/v1/forwardings/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  releaseMessage(id: string) {
    return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}/release`, { method: 'POST' });
  }

  listFolders(mailboxId: string) {
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/folders`);
  }

  getInboundMessage(id: string) {
    return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}`);
  }

  updateInboundMessage(id: string, changes: InboundChanges) {
    return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}`, { method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify(changes) });
  }

  replyToMessage(id: string, reply: Omit<ReplyInput, 'apiKey' | 'id'>) {
    return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}/reply`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(reply) });
  }

  forwardMessage(id: string, forward: Omit<ForwardInput, 'apiKey' | 'id'>) {
    return this.#request(`/api/v1/inbound/${encodeURIComponent(id)}/forward`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(forward) });
  }

  listThreads(mailboxId: string, { limit = 50 }: { limit?: number } = {}) {
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/threads?limit=${encodeURIComponent(limit)}`);
  }

  saveDraft(draft: Message) {
    return this.#request('/api/v1/drafts', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(draft) });
  }

  listDrafts({ limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/drafts?${page(limit, before, beforeId)}`);
  }

  sendDraft(id: string, { idempotencyKey }: { idempotencyKey?: string } = {}) {
    return this.#request(`/api/v1/drafts/${encodeURIComponent(id)}/send`, {
      method: 'POST', ...(idempotencyKey ? { headers: { 'idempotency-key': idempotencyKey } } : {}),
    });
  }

  saveTemplate(template: Message) {
    return this.#request('/api/v1/templates', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(template) });
  }

  renderTemplate(name: string, variables: Message = {}) {
    return this.#request(`/api/v1/templates/${encodeURIComponent(name)}/render`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ variables }),
    });
  }

  queueStats() {
    return this.#request('/api/v1/queue');
  }

  listAuditEvents({ limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/audit-events?${page(limit, before, beforeId)}`);
  }

  listEvents({ limit = 50, before, beforeId }: Page = {}) {
    return this.#request(`/api/v1/events?${page(limit, before, beforeId)}`);
  }

  #delete(kind: string, id: string) {
    return this.#request(`/api/v1/${kind}/${encodeURIComponent(id)}`, { method: 'DELETE' });
  }

  deleteMailbox(id: string) { return this.#delete('mailboxes', id); }

  deleteAlias(id: string) { return this.#delete('aliases', id); }

  deleteDomain(domain: string) { return this.#delete('domains', domain); }

  deleteDraft(id: string) { return this.#delete('drafts', id); }

  deleteTemplate(name: string) { return this.#delete('templates', name); }

  purge(before: string) {
    return this.#request('/api/v1/purge', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ before }) });
  }

  replayMessage(id: string) {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/replay`, { method: 'POST' });
  }

  listSuppressions() {
    return this.#request('/api/v1/suppressions');
  }

  addSuppression(address: string, reason?: 'manual' | 'complaint') {
    return this.#request('/api/v1/suppressions', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address, reason }),
    });
  }

  removeSuppression(address: string) {
    return this.#request(`/api/v1/suppressions/${encodeURIComponent(address)}`, { method: 'DELETE' });
  }

  listTemplateVersions(name: string) {
    return this.#request(`/api/v1/templates/${encodeURIComponent(name)}/versions`);
  }

  startConnection(provider: 'google' | 'microsoft', redirectUri: string) {
    return this.#request('/api/v1/connections', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ provider, redirectUri }) });
  }

  addImapConnection(connection: Omit<ImapConnectionInput, 'apiKey'>) {
    return this.#request('/api/v1/connections/imap', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(connection) });
  }

  syncConnection(id: string, limit?: number) {
    return this.#request(`/api/v1/connections/${encodeURIComponent(id)}/sync`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ limit }) });
  }

  addSmtpConnection(connection: Omit<SmtpConnectionInput, 'apiKey'>) {
    return this.#request('/api/v1/connections/smtp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(connection) });
  }

  completeConnection(state: string, code: string) {
    return this.#request('/api/v1/connections/complete', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ state, code }) });
  }

  listConnections() {
    return this.#request('/api/v1/connections');
  }

  verifyConnection(id: string) {
    return this.#request(`/api/v1/connections/${encodeURIComponent(id)}/verify`, { method: 'POST' });
  }

  removeConnection(id: string) {
    return this.#delete('connections', id);
  }

  listAttachments(id: string) {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/attachments`);
  }

  getAttachment(id: string, index: number) {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/attachments/${encodeURIComponent(index)}`);
  }

  cancelMessage(id: string) {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
  }

  resolveDelivery(id: string, action: 'accepted' | 'bounced' | 'retry') {
    return this.#request(`/api/v1/messages/${encodeURIComponent(id)}/resolve`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ action }),
    });
  }
}
