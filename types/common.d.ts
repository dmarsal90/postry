export type Scope = 'read' | 'send' | 'manage';
export type Awaitable<T> = T | Promise<T>;

export interface SmtpAuth { username: string; password: string }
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
}

export interface Limits { domains?: number; mailboxes?: number; aliases?: number; drafts?: number; templates?: number; storedBytes?: number }
export interface Encryption { activeKey: string; keys: Record<string, Buffer> }
export interface Webhook { url: string; secret: string; tenantId: string; projectId: string; maxAttempts?: number }
export interface TxtResolver { resolveTxt(name: string): Promise<string[][]> }
export interface DomainAuth {
  verifySpf?: boolean;
  verifyDmarc?: boolean;
  resolver?: any;
  organizationalDomain?: (domain: string) => string;
}

export interface ApiKeyOwner { tenantId: string; projectId: string }
export interface CreateApiKeyInput extends ApiKeyOwner { name: string; expiresAt?: string | null; scopes?: Scope[] }
export interface ApiKey extends ApiKeyOwner { id: string; name: string; scopes: Scope[]; secret: string }
export interface Keyed { apiKey?: string }
export interface ById extends Keyed { id: string }
export interface Paging extends Keyed { limit?: number; before?: string; beforeId?: string }
export interface MailboxPaging extends Paging { mailboxId: string }

// Optional parts of a message. bcc is delivered to but never written into the headers.
export interface Envelope {
  cc?: string[]; bcc?: string[]; replyTo?: string; headers?: Record<string, string>;
  tags?: string[]; metadata?: Record<string, string>; sendAt?: string;
}
export interface SendInput extends Keyed, Envelope { from: string; to: string[]; subject: string; text?: string; html?: string; idempotencyKey?: string | null }
export interface DraftInput extends Keyed, Envelope { id?: string; from: string; to?: string[]; subject?: string; text?: string; html?: string }
export interface SendDraftInput extends ById { idempotencyKey?: string }
export interface TemplateInput extends Keyed { name: string; subject: string; text?: string; html?: string }
export interface RenderInput extends Keyed { name: string; version?: number; variables?: Record<string, unknown> }
export interface SuppressionInput extends Keyed { address: string; reason?: 'manual' | 'complaint' }
export interface SuppressionPaging extends Keyed { limit?: number; after?: string }
export interface Suppression { address: string; reason: string; createdAt: string | Date }
export interface ResolveInput extends ById { action: 'accepted' | 'bounced' | 'retry' }
export interface SendResult { id: string; status: string; duplicate: boolean }

export interface Message extends Envelope { id: string; from: string; to: string[]; subject: string; text?: string; html?: string; status: string; createdAt: string | Date }
export interface InboundMessage {
  id: string; from: string | null; subject: string; text: string; html: string; status: string;
  messageId: string | null; inReplyTo: string | null; references: string[]; authResults: Record<string, unknown>; createdAt: string | Date;
}
export interface Draft extends Envelope { id: string; from: string; to: string[]; subject: string; text: string; html: string }
export interface Template { id: string; name: string; subject: string; text: string; html: string; version?: number }
export interface TemplateVersion { version: number; subject: string; text: string; html: string; createdAt: string | Date }
export interface Thread { id: string; subject: string; messages: InboundMessage[] }
export interface Mailbox { id: string; tenantId: string; projectId: string; address: string }

export interface ListenOptions { host?: string; port?: number }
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
  listMailboxMessages(input: MailboxPaging): Awaitable<InboundMessage[]>;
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
  listEvents(input: Paging): Awaitable<Array<{ id: string; type: string }>>;
  dispatchEvents(options?: DispatchOptions): Promise<number>;
}
export interface MaintenanceStore {
  purge(input: Keyed & { before: string }): Awaitable<{ messages: number; inbound: number; events: number }>;
  reencrypt(): Awaitable<{ rows: number }>;
}
export interface StoreRuntime {
  deliverNext(options?: ClaimOptions): Promise<unknown>;
  listen(options?: ListenOptions): Promise<Listener>;
  listenSmtp(options?: SmtpListenOptions): Promise<Listener>;
  startWorker(options?: WorkerOptions): Worker;
  close(): Promise<void>;
}
export interface SuppressionStore {
  addSuppression(input: SuppressionInput): Awaitable<{ address: string; reason: string }>;
  listSuppressions(input: SuppressionPaging): Awaitable<Suppression[]>;
  removeSuppression(input: Keyed & { address: string }): Awaitable<{ deleted: boolean }>;
}
export interface MailStore extends SuppressionStore, AccountStore, DomainStore, MailboxStore, ContentStore, MessageStore, EventStore, MaintenanceStore, StoreRuntime {}
