export type Scope = 'read' | 'send' | 'manage';
export type Awaitable<T> = T | Promise<T>;

// accessToken selects XOAUTH2; otherwise password is sent with PLAIN.
export interface SmtpAuth { username: string; password?: string; accessToken?: string }
export interface DkimSigner { sign(raw: string | Buffer): string }
export interface SmtpTransport {
  host?: string;
  port?: number;
  direct?: boolean;
  secure?: 'starttls' | 'tls' | false | string;
  auth?: SmtpAuth;
  dkim?: DkimSigner;
  timeoutMs?: number;
  sessionTimeoutMs?: number;
  rejectUnauthorized?: boolean;
  ca?: string | Buffer;
  servername?: string;
  helo?: string;
  allowPrivateMx?: boolean;
  mxHost?: string;
  maxAttempts?: number;
  retryDelayMs?: number;
  retryWindowMs?: number;
  // MTA-STS (RFC 8461) for direct delivery; on unless false. The functions replace DNS and HTTPS.
  mtaSts?: false | MtaStsOptions;
}

export interface MtaStsOptions { resolveTxt?: (name: string) => Promise<string[][]>; fetchPolicy?: (domain: string) => Promise<string> }

export interface Limits { domains?: number; mailboxes?: number; aliases?: number; drafts?: number; templates?: number; rules?: number; forwardings?: number; storedBytes?: number }
export interface Encryption { activeKey: string; keys: Record<string, Buffer> }
export interface Webhook { url: string; secret: string; tenantId: string; projectId: string; maxAttempts?: number }
export interface WebhookDestinationOptions { allowPrivate?: boolean; ca?: string }
export interface WebhookEndpoint { id: string; url: string; createdAt: string | Date }
export interface WebhookDelivery { id: string; type: string; status: string; attempts: number; responseCode: number | null; updatedAt: string | Date }
export interface WebhookDeliveryPaging extends Paging { apiKey?: string; id: string; status?: string }
export interface TxtResolver { resolveTxt(name: string): Promise<string[][]> }
export interface DomainAuth {
  verifySpf?: boolean;
  verifyDmarc?: boolean;
  resolver?: any;
  organizationalDomain?: (domain: string) => string;
}

export interface ApiKeyOwner { tenantId: string; projectId: string }
// Narrows what a key can do; `allowedSenders` holds addresses or @domain, `allowedIps` addresses or CIDR ranges (HTTP API only).
export interface KeyRestrictions { allowedSenders?: string[]; allowedIps?: string[] }
export interface CreateApiKeyInput extends ApiKeyOwner, KeyRestrictions { name: string; expiresAt?: string | null; scopes?: Scope[] }
export interface ApiKey extends ApiKeyOwner, KeyRestrictions { id: string; name: string; scopes: Scope[]; secret: string }
export interface Keyed { apiKey?: string }
export interface ById extends Keyed { id: string }
export interface Paging extends Keyed { limit?: number; before?: string; beforeId?: string }
export interface MailboxPaging extends Paging { mailboxId: string }
export interface CreateKeyInput extends Keyed, KeyRestrictions { name: string; scopes?: Scope[]; expiresAt?: string | null }
export interface KeyInfo extends KeyRestrictions { id: string; name: string; scopes: Scope[]; createdAt: string | Date; expiresAt: string | Date | null; revokedAt: string | Date | null }
export interface DeliveryPaging extends Paging { status?: string }
export interface Delivery { id: string; messageId: string; recipient: string; status: string; responseCode: number | null; updatedAt: string | Date }
export interface Metrics { queue: Record<string, number>; deliveries: Record<string, number>; webhooks: Record<string, number>; webhookDeliveries: Record<string, number> }

// Optional parts of a message. bcc is delivered to but never written into the headers.
export interface Envelope {
  cc?: string[]; bcc?: string[]; replyTo?: string; headers?: Record<string, string>;
  tags?: string[]; metadata?: Record<string, string>; sendAt?: string;
}
export interface AttachmentInput { filename: string; contentType?: string; content: Uint8Array | string }
export interface AttachmentInfo { filename: string; contentType: string; size: number; sha256: string }
export interface AttachmentContent extends AttachmentInfo { content: Buffer }
export interface BlobRef { tenantId: string; projectId: string; key: string }
// Where attachment bytes live; S3ObjectStore implements it. PostgreSQL needs one that every worker can reach.
export interface BlobStore {
  put(object: BlobRef, body: Buffer): unknown;
  get(object: BlobRef): { body: Buffer } | Promise<{ body: Buffer }>;
  delete(object: BlobRef): unknown;
}
export interface SendInput extends Keyed, Envelope {
  attachments?: AttachmentInput[]; from: string; to: string[]; subject: string; text?: string; html?: string; idempotencyKey?: string | null }
export interface DraftInput extends Keyed, Envelope { id?: string; from: string; to?: string[]; subject?: string; text?: string; html?: string }
export interface SendDraftInput extends ById { idempotencyKey?: string }
export interface TemplateInput extends Keyed { name: string; subject: string; text?: string; html?: string }
export interface RenderInput extends Keyed { name: string; version?: number; variables?: Record<string, unknown> }
export interface SuppressionInput extends Keyed { address: string; reason?: 'manual' | 'complaint' }
export interface SuppressionPaging extends Keyed { limit?: number; after?: string }
export interface Suppression { address: string; reason: string; createdAt: string | Date }
export interface ResolveInput extends ById { action: 'accepted' | 'bounced' | 'retry' }
export interface SendResult { id: string; status: string; duplicate: boolean }

export interface Message extends Envelope {
  // Present when the message goes through a connected account.
  via?: { provider: ConnectionProvider; account: string }; id: string; from: string; to: string[]; subject: string; text?: string; html?: string; status: string; createdAt: string | Date }
export interface InboundFilters { folder?: string; label?: string; unread?: boolean; from?: string; subject?: string; since?: string; until?: string }
export interface InboundChanges { read?: boolean; folder?: string; labels?: string[] }
export interface ReplyInput extends ById { from?: string; text?: string; html?: string; replyAll?: boolean; idempotencyKey?: string | null }
export interface ForwardInput extends ById { from?: string; to: string[]; text?: string; idempotencyKey?: string | null }
export interface MemberInput { tenantId: string; projectId: string; userId: string }
export interface User { id: string; tenantId: string; email: string; name: string; createdAt?: string | Date }
export interface UserToken { token: string; expiresAt: string; userId: string; role: 'admin' | 'member' }
export interface SignInInput { projectId: string; email: string; password: string }
export interface UserStore {
  createUser(input: { tenantId: string; email: string; name: string; password?: string | null }): Promise<User>;
  listUsers(input: { tenantId: string }): Awaitable<User[]>;
  deleteUser(input: { tenantId: string; userId: string }): Awaitable<{ deleted: boolean }>;
  setPassword(input: { tenantId: string; userId: string; password: string | null }): Promise<{ updated: boolean }>;
  setMembership(input: MemberInput & { role: 'admin' | 'member' | null }): Awaitable<{ userId: string; projectId: string; role: 'admin' | 'member' | null }>;
  setMailboxAccess(input: MemberInput & { mailboxIds: string[] }): Awaitable<{ userId: string; projectId: string; mailboxIds: string[] }>;
  createUserToken(input: MemberInput & { expiresAt?: string }): Awaitable<UserToken>;
  revokeUserTokens(input: { tenantId: string; userId: string }): Awaitable<{ revoked: number }>;
  signIn(input: SignInInput): Promise<UserToken>;
  signOut(input: { apiKey?: string }): Awaitable<{ signedOut: boolean }>;
}
export interface SubmissionListenOptions {
  host?: string; port?: number; key?: string | Buffer; cert?: string | Buffer; implicitTls?: boolean;
  maxConnectionsPerIp?: number; maxAuthFailuresPerMinute?: number; onError?: (error: { code: string }) => void;
}
export interface Forwarding { id: string; mailboxId: string; address: string; confirmed: boolean; createdAt?: string | Date }
export interface Scanner { scan(rawMime: Buffer): { verdict: 'clean' | 'spam' | 'infected' } | Promise<{ verdict: 'clean' | 'spam' | 'infected' }> }
export interface RuleInput { from?: string | null; subject?: string | null; folder?: string | null; labels?: string[]; read?: boolean; quarantine?: boolean }
export interface InboundRule { id: string; mailboxId: string | null; from: string | null; subject: string | null; folder: string | null; labels: string[]; read: boolean; quarantine: boolean }
export interface RoutingInput { apiKey?: string; domain: string; catchAllMailboxId?: string | null; postmasterMailboxId?: string | null }
export interface DomainRouting { domain: string; catchAllMailboxId: string | null; postmasterMailboxId: string | null }
export interface Folder { folder: string; total: number; unread: number }
export interface InboundMessage {
  mailboxId: string; scan: 'not_scanned' | 'clean' | 'spam' | 'infected'; headerFrom: string | null; read: boolean; folder: string; labels: string[];
  id: string; from: string | null; subject: string; text: string; html: string; status: string;
  messageId: string | null; inReplyTo: string | null; references: string[]; authResults: Record<string, unknown>; createdAt: string | Date;
}
export interface Draft extends Envelope { id: string; from: string; to: string[]; subject: string; text: string; html: string }
export interface Template { id: string; name: string; subject: string; text: string; html: string; version?: number }
export interface TemplateVersion { version: number; subject: string; text: string; html: string; createdAt: string | Date }
export interface Thread { id: string; subject: string; messages: InboundMessage[] }
export interface Mailbox { id: string; tenantId: string; projectId: string; address: string }

export interface ListenOptions { host?: string; port?: number }
// After this many failed sign-ins from one address in a minute it gets 429; 0 turns the limit off.
export interface HttpListenOptions extends ListenOptions { maxAuthFailuresPerMinute?: number }
export interface SmtpListenOptions extends ListenOptions {
  key?: string | Buffer;
  cert?: string | Buffer;
  requireTls?: boolean;
  maxMessageBytes?: number;
  maxMessagesPerMinutePerIp?: number;
  maxConnectionsPerIp?: number;
  domainAuth?: DomainAuth;
  onError?: (error: { code: string }) => void;
}
export interface Listener { host: string; port: number; close(): Promise<void> }
export interface WorkerOptions { workerId?: string; pollIntervalMs?: number; leaseMs?: number; onError?: (error: { code: string }) => void }
export interface Worker { close(): Promise<void> }
export interface ClaimOptions { workerId?: string; leaseMs?: number }
export interface DispatchOptions { limit?: number; nowMs?: number }
export interface RevalidateOptions { resolver?: TxtResolver; now?: Date; limit?: number }

// Ports implemented by both storage backends, one per responsibility. SQLite answers synchronously where no I/O is pending.
export interface AccountStore {
  createTenant(input: { id?: string; name: string }): Awaitable<{ id: string; name: string }>;
  createProject(input: { tenantId: string; id?: string; name: string }): Awaitable<{ id: string; tenantId: string; name: string }>;
  createApiKey(input: CreateApiKeyInput): Awaitable<ApiKey>;
  rotateApiKey(input: ApiKeyOwner & { keyId: string }): Awaitable<ApiKey>;
  revokeApiKey(input: ApiKeyOwner & { keyId: string }): Awaitable<boolean>;
}
export interface DomainStore {
  createDomain(input: Keyed & { domain: string }): Awaitable<{ domain: string; verified: boolean; verificationRecord?: { name: string; value: string } }>;
  verifyDomain(input: Keyed & { domain: string; resolver?: TxtResolver }): Awaitable<{ domain: string; verified: boolean }>;
  revalidateDomains(options?: RevalidateOptions): Awaitable<{ checked: number; revoked: number }>;
  listDomains(input: Keyed): Awaitable<Array<{ domain: string; verified: boolean }>>;
  deleteDomain(input: Keyed & { domain: string }): Awaitable<{ deleted: boolean }>;
}
export interface MailboxStore {
  createMailbox(input: Keyed & { address: string }): Awaitable<Mailbox>;
  listMailboxes(input: Paging): Awaitable<Mailbox[]>;
  deleteMailbox(input: ById): Awaitable<{ deleted: boolean }>;
  createAlias(input: Keyed & { mailboxId: string; address: string }): Awaitable<Mailbox & { mailboxId: string }>;
  deleteAlias(input: ById): Awaitable<{ deleted: boolean }>;
  listMailboxMessages(input: MailboxPaging & InboundFilters): Awaitable<InboundMessage[]>;
  getInboundMessage(input: ById): Awaitable<InboundMessage>;
  updateInboundMessage(input: ById & InboundChanges): Awaitable<InboundMessage>;
  listFolders(input: Keyed & { mailboxId: string }): Awaitable<Folder[]>;
  createRule(input: Keyed & RuleInput & { mailboxId?: string | null }): Awaitable<InboundRule>;
  listRules(input: Keyed): Awaitable<InboundRule[]>;
  deleteRule(input: ById): Awaitable<{ deleted: boolean }>;
  setDomainRouting(input: RoutingInput): Awaitable<DomainRouting>;
  listDomainRouting(input: Keyed): Awaitable<DomainRouting[]>;
  releaseMessage(input: ById): Awaitable<{ id: string; status: string }>;
  createWebhook(input: Keyed & { url: string }): Awaitable<(WebhookEndpoint & { secret: string })>;
  listWebhooks(input?: Keyed): Awaitable<WebhookEndpoint[]>;
  rotateWebhookSecret(input: ById): Awaitable<{ id: string; secret: string }>;
  deleteWebhook(input: ById): Awaitable<{ deleted: boolean }>;
  listWebhookDeliveries(input: WebhookDeliveryPaging): Awaitable<WebhookDelivery[]>;
  retryWebhookDelivery(input: ById & { eventId: string }): Awaitable<{ retried: boolean }>;
  createForwarding(input: Keyed & { mailboxId: string; address: string }): Awaitable<Forwarding>;
  confirmForwarding(input: ById & { code: string }): Awaitable<{ id: string; confirmed: boolean }>;
  listForwardings(input?: Keyed): Awaitable<Forwarding[]>;
  deleteForwarding(input: ById): Awaitable<{ deleted: boolean }>;
  forwardPending(input?: { limit?: number }): Awaitable<number>;
  replyToMessage(input: ReplyInput): Promise<SendResult>;
  forwardMessage(input: ForwardInput): Promise<SendResult>;
  listThreads(input: Keyed & { mailboxId: string; limit?: number }): Awaitable<Thread[]>;
}
export interface ContentStore {
  saveDraft(input: DraftInput): Awaitable<Draft>;
  getDraft(input: ById): Awaitable<Draft>;
  listDrafts(input: Paging): Awaitable<Draft[]>;
  sendDraft(input: SendDraftInput): Awaitable<SendResult>;
  deleteDraft(input: ById): Awaitable<{ deleted: boolean }>;
  saveTemplate(input: TemplateInput): Awaitable<Template>;
  listTemplateVersions(input: Keyed & { name: string }): Awaitable<TemplateVersion[]>;
  renderTemplate(input: RenderInput): Awaitable<{ subject: string; text: string; html: string }>;
  deleteTemplate(input: Keyed & { name: string }): Awaitable<{ deleted: boolean }>;
}
export interface MessageStore {
  send(input: SendInput): Awaitable<SendResult>;
  cancel(input: ById): Awaitable<{ id: string; status: string }>;
  replay(input: ById): Awaitable<{ id: string; status: string }>;
  getMessage(input: ById): Awaitable<Message>;
  listMessages(input: Paging): Awaitable<Message[]>;
  resolveDelivery(input: ResolveInput): Awaitable<{ id: string; status: string }>;
  queueStats(input: Keyed): Awaitable<Record<string, number>>;
}
export interface EventStore {
  listEvents(input: Paging & { messageId?: string }): Awaitable<Array<{ id: string; type: string }>>;
  listKeys(input: Paging): Awaitable<KeyInfo[]>;
  issueKey(input: CreateKeyInput): Awaitable<ApiKey>;
  rotateKey(input: ById): Awaitable<ApiKey>;
  revokeKey(input: ById): Awaitable<{ revoked: boolean }>;
  listDeliveries(input: DeliveryPaging): Awaitable<Delivery[]>;
  metrics(input: Keyed): Awaitable<Metrics>;
  ready(): Awaitable<{ ready: boolean }>;
  dispatchEvents(options?: DispatchOptions): Promise<number>;
}
export interface AuditEvent { id: string; keyId: string | null; action: string; target: string | null; outcome: 'ok' | 'denied' | 'failed'; createdAt: string | Date }
export interface AuditStore {
  listAuditEvents(input: Paging): Awaitable<AuditEvent[]>;
}
export interface MaintenanceStore {
  purge(input: Keyed & { before: string }): Awaitable<{ messages: number; inbound: number; events: number }>;
  reencrypt(): Awaitable<{ rows: number }>;
}
export interface StoreRuntime {
  deliverNext(options?: ClaimOptions): Promise<unknown>;
  listen(options?: HttpListenOptions): Promise<Listener>;
  listenSmtp(options?: SmtpListenOptions): Promise<Listener>;
  listenSubmission(options?: SubmissionListenOptions): Promise<Listener>;
  startWorker(options?: WorkerOptions): Worker;
  close(): Promise<void>;
}
export interface SuppressionStore {
  addSuppression(input: SuppressionInput): Awaitable<{ address: string; reason: string }>;
  listSuppressions(input: SuppressionPaging): Awaitable<Suppression[]>;
  removeSuppression(input: Keyed & { address: string }): Awaitable<{ deleted: boolean }>;
}
export interface AttachmentStore {
  listAttachments(input: ById): Promise<AttachmentInfo[]>;
  getAttachment(input: ById & { index: number }): Promise<AttachmentContent>;
}
export type ProviderName = 'google' | 'microsoft';
export type ConnectionProvider = ProviderName | 'smtp' | 'imap';
// Operator settings for the SMTP servers that users connect.
export interface SmtpConnectionOptions { allowPrivateHosts?: boolean; ca?: string | Buffer }
export interface SmtpConnectionInput extends Keyed {
  address: string; host: string; port?: number; secure?: 'tls' | 'required-starttls'; username?: string;
  password?: string; oauth2?: { provider: ProviderName; refreshToken: string };
}
// Your own OAuth app registrations; `tenant` applies to Microsoft only.
export type OAuthClients = Partial<Record<ProviderName, { clientId: string; clientSecret?: string; tenant?: string }>>;
export interface ImapConnectionInput extends SmtpConnectionInput { mailboxId: string; folder?: string }
export interface SyncInput extends ById { limit?: number }
export interface SyncResult { imported: number; duplicates: number; skipped: number; hasMore: boolean; stopped?: 'mailbox_full' }
export interface Connection { id: string; provider: ConnectionProvider; account: string | null; status: string; scopes: string[]; createdAt: string }
export interface StartConnectionInput extends Keyed { provider: ProviderName; redirectUri: string }
export interface CompleteConnectionInput extends Keyed { state: string; code: string }
export interface ConnectionStore {
  startConnection(input: StartConnectionInput): Promise<{ id: string; authorizationUrl: string; expiresAt: string }>;
  completeConnection(input: CompleteConnectionInput): Promise<Connection>;
  listConnections(input: Keyed): Promise<Connection[]>;
  verifyConnection(input: ById): Promise<Connection>;
  removeConnection(input: ById): Promise<{ deleted: boolean; revoked: boolean }>;
  addSmtpConnection(input: SmtpConnectionInput): Promise<Connection>;
  addImapConnection(input: ImapConnectionInput): Promise<Connection>;
  syncConnection(input: SyncInput): Promise<SyncResult>;
}
export interface MailStore extends ConnectionStore, AttachmentStore, SuppressionStore, AccountStore, DomainStore, MailboxStore, ContentStore, MessageStore, EventStore, AuditStore, MaintenanceStore, StoreRuntime, UserStore {}
