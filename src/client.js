/** @typedef {{ limit?: number, before?: string, beforeId?: string }} Page */
const page = (limit, before, beforeId) => new URLSearchParams({ limit, ...(before ? { before } : {}), ...(beforeId ? { beforeId } : {}) });

export class PostryClient {
  /** @param {{ apiKey?: string, baseUrl?: string, fetchImpl?: typeof fetch, timeoutMs?: number }} [options] */
  constructor({ baseUrl = 'http://127.0.0.1:3000', apiKey, fetchImpl = fetch, timeoutMs = 10_000 } = {}) {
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

  /** @param {object} message
   * @param {{ idempotencyKey?: string }} [options] */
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

  /** @param {Page} [options] */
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

  /** @param {Page} [options] */
  listMailboxes({ limit = 50, before, beforeId } = {}) {
    return this.#request(`/api/v1/mailboxes?${page(limit, before, beforeId)}`);
  }

  createMailboxAlias(mailboxId, address) {
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/aliases`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ address }),
    });
  }

  /** @param {string} mailboxId
   * @param {Page} [options] */
  listMailboxMessages(mailboxId, { limit = 50, before, beforeId } = {}) {
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/messages?${page(limit, before, beforeId)}`);
  }

  listThreads(mailboxId, { limit = 50 } = {}) {
    return this.#request(`/api/v1/mailboxes/${encodeURIComponent(mailboxId)}/threads?limit=${encodeURIComponent(limit)}`);
  }

  saveDraft(draft) {
    return this.#request('/api/v1/drafts', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(draft) });
  }

  /** @param {Page} [options] */
  listDrafts({ limit = 50, before, beforeId } = {}) {
    return this.#request(`/api/v1/drafts?${page(limit, before, beforeId)}`);
  }

  /** @param {string} id
   * @param {{ idempotencyKey?: string }} [options] */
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

  /** @param {Page} [options] */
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
