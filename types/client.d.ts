export declare class PostryClient {
  constructor(options: { apiKey: string; baseUrl?: string; fetchImpl?: typeof fetch; timeoutMs?: number });
  send(message: Record<string, unknown>, options?: { idempotencyKey?: string }): Promise<any>;
  createDomain(domain: string): Promise<any>;
  listDomains(): Promise<any>;
  verifyDomain(domain: string): Promise<any>;
  listMessages(options?: Page): Promise<any>;
  createMailbox(address: string): Promise<any>;
  listMailboxes(options?: Page): Promise<any>;
  createMailboxAlias(mailboxId: string, address: string): Promise<any>;
  listMailboxMessages(mailboxId: string, options?: Page): Promise<any>;
  listThreads(mailboxId: string, options?: { limit?: number }): Promise<any>;
  saveDraft(draft: Record<string, unknown>): Promise<any>;
  listDrafts(options?: Page): Promise<any>;
  sendDraft(id: string, options?: { idempotencyKey?: string }): Promise<any>;
  saveTemplate(template: Record<string, unknown>): Promise<any>;
  renderTemplate(name: string, variables?: Record<string, unknown>): Promise<any>;
  listEvents(options?: Page): Promise<any>;
  queueStats(): Promise<any>;
  replayMessage(id: string): Promise<any>;
  listSuppressions(): Promise<any>;
  addSuppression(address: string, reason?: 'manual' | 'complaint'): Promise<any>;
  removeSuppression(address: string): Promise<any>;
  listTemplateVersions(name: string): Promise<any>;
  listAttachments(id: string): Promise<any>;
  getAttachment(id: string, index: number): Promise<any>;
  cancelMessage(id: string): Promise<any>;
  resolveDelivery(id: string, action: 'accepted' | 'bounced' | 'retry'): Promise<any>;
  purge(before: string): Promise<any>;
  deleteMailbox(id: string): Promise<any>;
  deleteAlias(id: string): Promise<any>;
  deleteDomain(domain: string): Promise<any>;
  deleteDraft(id: string): Promise<any>;
  deleteTemplate(name: string): Promise<any>;
}
export interface Page { limit?: number; before?: string; beforeId?: string }
