import type { Encryption, Limits, SmtpTransport, TxtResolver, Webhook, ApiKey, ApiKeyOwner, ById, ClaimOptions, CreateApiKeyInput, DispatchOptions, Draft, DraftInput, InboundMessage, Keyed, ListenOptions, Listener, Mailbox, MailboxPaging, Message, Paging, RenderInput, ResolveInput, RevalidateOptions, SendDraftInput, SendInput, SendResult, SmtpListenOptions, Template, TemplateInput, Thread, Worker, WorkerOptions, Suppression, SuppressionInput, SuppressionPaging, TemplateVersion, AttachmentContent, AttachmentInfo, BlobStore, Connection, StartConnectionInput, CompleteConnectionInput, OAuthClients, SmtpConnectionOptions, SmtpConnectionInput, ImapConnectionInput, SyncInput, SyncResult, AuditEvent, HttpListenOptions } from './common.js';

export type * from './common.js';

export interface PostgresStoreOptions {
  connectionString?: string;
  pool?: any;
  maxPendingJobs?: number;
  attachmentStore?: BlobStore | null;
  maxAttempts?: number;
  smtpTransport?: SmtpTransport | null;
  domainResolver?: TxtResolver;
  oauth?: OAuthClients;
  providerFetch?: typeof fetch;
  // Lets messages from a connected account leave through Gmail or Graph. Off by default.
  providerSending?: boolean;
  smtpConnections?: SmtpConnectionOptions;
  retryWindowMs?: number;
  limits?: Limits;
  encryption?: Encryption | null;
  webhook?: Webhook | null;
}

export declare class PostgresStore {
  constructor(options: PostgresStoreOptions);
  migrate(): Promise<boolean>;
  listenApi(options?: HttpListenOptions): Promise<Listener>;
  claimMessage(options?: ClaimOptions): Promise<any>;
  deliverClaimed(job: any): Promise<unknown>;
  completeMessage(input: ApiKeyOwner & { jobId: string; workerId: string; status?: string }): Promise<boolean>;
  failMessage(input: ApiKeyOwner & { jobId: string; workerId: string; errorCode?: string; retryDelayMs?: number; maxAttempts?: number; terminalStatus?: string }): Promise<{ status: string; attempts: number } | null>;
  storeInbound(input: ApiKeyOwner & { mailboxId: string; rawMime: Buffer; envelopeFrom?: string | null; subject?: string; text?: string; html?: string; status?: string }): Promise<{ id: string; mailboxId: string; status: string }>;
  createTenant(input: { id?: string; name: string }): Promise<{ id: string; name: string }>;
  createProject(input: { tenantId: string; id?: string; name: string }): Promise<{ id: string; tenantId: string; name: string }>;
  createApiKey(input: CreateApiKeyInput): Promise<ApiKey>;
  rotateApiKey(input: ApiKeyOwner & { keyId: string }): Promise<ApiKey>;
  revokeApiKey(input: ApiKeyOwner & { keyId: string }): Promise<boolean>;
  createDomain(input: Keyed & { domain: string }): Promise<{ domain: string; verified: boolean; verificationRecord?: { name: string; value: string } }>;
  verifyDomain(input: Keyed & { domain: string; resolver?: TxtResolver }): Promise<{ domain: string; verified: boolean }>;
  revalidateDomains(options?: RevalidateOptions): Promise<{ checked: number; revoked: number }>;
  listDomains(input: Keyed): Promise<Array<{ domain: string; verified: boolean }>>;
  deleteDomain(input: Keyed & { domain: string }): Promise<{ deleted: boolean }>;
  createMailbox(input: Keyed & { address: string }): Promise<Mailbox>;
  listMailboxes(input: Paging): Promise<Mailbox[]>;
  deleteMailbox(input: ById): Promise<{ deleted: boolean }>;
  createAlias(input: Keyed & { mailboxId: string; address: string }): Promise<Mailbox & { mailboxId: string }>;
  deleteAlias(input: ById): Promise<{ deleted: boolean }>;
  listMailboxMessages(input: MailboxPaging): Promise<InboundMessage[]>;
  listThreads(input: Keyed & { mailboxId: string; limit?: number }): Promise<Thread[]>;
  saveDraft(input: DraftInput): Promise<Draft>;
  getDraft(input: ById): Promise<Draft>;
  listDrafts(input: Paging): Promise<Draft[]>;
  sendDraft(input: SendDraftInput): Promise<SendResult>;
  deleteDraft(input: ById): Promise<{ deleted: boolean }>;
  saveTemplate(input: TemplateInput): Promise<Template>;
  listTemplateVersions(input: Keyed & { name: string }): Promise<TemplateVersion[]>;
  renderTemplate(input: RenderInput): Promise<{ subject: string; text: string; html: string }>;
  deleteTemplate(input: Keyed & { name: string }): Promise<{ deleted: boolean }>;
  send(input: SendInput): Promise<SendResult>;
  getMessage(input: ById): Promise<Message>;
  listMessages(input: Paging): Promise<Message[]>;
  replay(input: ById): Promise<{ id: string; status: string }>;
  addSuppression(input: SuppressionInput): Promise<{ address: string; reason: string }>;
  listSuppressions(input: SuppressionPaging): Promise<Suppression[]>;
  removeSuppression(input: Keyed & { address: string }): Promise<{ deleted: boolean }>;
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
  cancel(input: ById): Promise<{ id: string; status: string }>;
  resolveDelivery(input: ResolveInput): Promise<{ id: string; status: string }>;
  listAuditEvents(input: Paging): Promise<AuditEvent[]>;
  listEvents(input: Paging): Promise<Array<{ id: string; type: string }>>;
  queueStats(input: Keyed): Promise<Record<string, number>>;
  purge(input: Keyed & { before: string }): Promise<{ messages: number; inbound: number; events: number }>;
  reencrypt(): Promise<{ rows: number }>;
  dispatchEvents(options?: DispatchOptions): Promise<number>;
  deliverNext(options?: ClaimOptions): Promise<unknown>;
  listen(options?: HttpListenOptions): Promise<Listener>;
  listenSmtp(options?: SmtpListenOptions): Promise<Listener>;
  startWorker(options?: WorkerOptions): Worker;
  close(): Promise<void>;
}
