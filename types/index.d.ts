import type { Encryption, Limits, SmtpTransport, TxtResolver, Webhook, ApiKey, ApiKeyOwner, ById, ClaimOptions, CreateApiKeyInput, DispatchOptions, Draft, DraftInput, InboundMessage, Keyed, ListenOptions, Listener, Mailbox, MailboxPaging, Message, Paging, RenderInput, ResolveInput, RevalidateOptions, SendDraftInput, SendInput, SendResult, SmtpListenOptions, Template, TemplateInput, Thread, Worker, WorkerOptions, Suppression, SuppressionInput, SuppressionPaging, TemplateVersion, AttachmentContent, AttachmentInfo, Connection, StartConnectionInput, CompleteConnectionInput, OAuthClients, SmtpConnectionOptions, SmtpConnectionInput, ImapConnectionInput, SyncInput, SyncResult, AuditEvent, HttpListenOptions } from './common.js';

export type * from './common.js';

export interface PostryOptions {
  mode?: 'local';
  dataDir?: string;
  databaseFile?: string;
  database?: { driver?: 'sqlite' };
  queue?: { driver?: 'sqlite'; maxPendingJobs?: number };
  storage?: { driver?: 'local' };
  smtpTransport?: SmtpTransport | null;
  webhook?: Webhook | null;
  limits?: Limits;
  encryption?: Encryption | null;
  allowPublicSmtp?: boolean;
  domainResolver?: TxtResolver;
  oauth?: OAuthClients;
  providerFetch?: typeof fetch;
  // Lets messages from a connected account leave through Gmail or Graph. Off by default.
  providerSending?: boolean;
  smtpConnections?: SmtpConnectionOptions;
}

export declare class Postry {
  static create(options?: PostryOptions): Promise<Postry>;
  static restore(options: PostryOptions & { backupPath: string; dataDir: string; sha256?: string }): Promise<Postry>;
  claimJob(options?: ClaimOptions): { id: string; messageId: string; workerId: string; attempts: number } | null;
  completeJob(input: { jobId: string; workerId: string; deliveryStatus?: string }): boolean;
  failJob(input: { jobId: string; workerId: string; errorCode?: string; retryDelayMs?: number; maxAttempts?: number }): boolean;
  processNext(options?: ClaimOptions): { id: string; status: string } | null;
  backup(input: { destination: string }): Promise<{ path: string; sha256: string; sizeBytes: number }>;
  createTenant(input: { id?: string; name: string }): { id: string; name: string };
  createProject(input: { tenantId: string; id?: string; name: string }): { id: string; tenantId: string; name: string };
  createApiKey(input: CreateApiKeyInput): ApiKey;
  rotateApiKey(input: ApiKeyOwner & { keyId: string }): ApiKey;
  revokeApiKey(input: ApiKeyOwner & { keyId: string }): boolean;
  createDomain(input: Keyed & { domain: string }): { domain: string; verified: boolean; verificationRecord?: { name: string; value: string } };
  verifyDomain(input: Keyed & { domain: string; resolver?: TxtResolver }): Promise<{ domain: string; verified: boolean }>;
  revalidateDomains(options?: RevalidateOptions): Promise<{ checked: number; revoked: number }>;
  listDomains(input: Keyed): Array<{ domain: string; verified: boolean }>;
  deleteDomain(input: Keyed & { domain: string }): { deleted: boolean };
  createMailbox(input: Keyed & { address: string }): Mailbox;
  listMailboxes(input: Paging): Mailbox[];
  deleteMailbox(input: ById): { deleted: boolean };
  createAlias(input: Keyed & { mailboxId: string; address: string }): Mailbox & { mailboxId: string };
  deleteAlias(input: ById): { deleted: boolean };
  listMailboxMessages(input: MailboxPaging): InboundMessage[];
  listThreads(input: Keyed & { mailboxId: string; limit?: number }): Thread[];
  saveDraft(input: DraftInput): Draft;
  getDraft(input: ById): Draft;
  listDrafts(input: Paging): Draft[];
  sendDraft(input: SendDraftInput): SendResult;
  deleteDraft(input: ById): { deleted: boolean };
  saveTemplate(input: TemplateInput): Template;
  listTemplateVersions(input: Keyed & { name: string }): TemplateVersion[];
  renderTemplate(input: RenderInput): { subject: string; text: string; html: string };
  deleteTemplate(input: Keyed & { name: string }): { deleted: boolean };
  send(input: SendInput): SendResult;
  getMessage(input: ById): Message;
  listMessages(input: Paging): Message[];
  replay(input: ById): { id: string; status: string };
  addSuppression(input: SuppressionInput): { address: string; reason: string };
  listSuppressions(input: SuppressionPaging): Suppression[];
  removeSuppression(input: Keyed & { address: string }): { deleted: boolean };
  startConnection(input: StartConnectionInput): Promise<{ id: string; authorizationUrl: string; expiresAt: string }>;
  completeConnection(input: CompleteConnectionInput): Promise<Connection>;
  listConnections(input: Keyed): Promise<Connection[]>;
  verifyConnection(input: ById): Promise<Connection>;
  removeConnection(input: ById): Promise<{ deleted: boolean; revoked: boolean }>;
  addSmtpConnection(input: SmtpConnectionInput): Promise<Connection>;
  addImapConnection(input: ImapConnectionInput): Promise<Connection>;
  syncConnection(input: SyncInput): Promise<SyncResult>;
  listAttachments(input: ById): Promise<AttachmentInfo[]>;
  getAttachment(input: ById & { index: number }): Promise<AttachmentContent>;
  cancel(input: ById): { id: string; status: string };
  resolveDelivery(input: ResolveInput): { id: string; status: string };
  listAuditEvents(input: Paging): AuditEvent[];
  listEvents(input: Paging): Array<{ id: string; type: string }>;
  queueStats(input: Keyed): Record<string, number>;
  purge(input: Keyed & { before: string }): { messages: number; inbound: number; events: number };
  reencrypt(): { rows: number };
  dispatchEvents(options?: DispatchOptions): Promise<number>;
  deliverNext(options?: ClaimOptions): Promise<unknown>;
  listen(options?: HttpListenOptions): Promise<Listener>;
  listenSmtp(options?: SmtpListenOptions): Promise<Listener>;
  startWorker(options?: WorkerOptions): Worker;
  close(): Promise<void>;
}
