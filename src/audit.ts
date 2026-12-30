// Audit trail: which actions are recorded and what identifies their object. Never bodies, secrets or message content.
export interface AuditActor { tenantId: string; projectId: string; keyId: string | null }
export interface AuditEntry extends AuditActor { action: string; target: string | null; outcome: 'ok' | 'denied' | 'failed' }

type Pick = (input: any, result: any) => unknown;
const made: Pick = (_input, result) => result?.id;
const id: Pick = (input, result) => input?.id ?? result?.id;
const address: Pick = (input) => input?.address;
const domain: Pick = (input, result) => input?.domain ?? input?.id ?? result?.domain;
const name: Pick = (input) => input?.name;
const keyId: Pick = (input) => input?.keyId;

export const AUDITED: Record<string, Pick> = {
  send: made, sendDraft: id, replay: id, cancel: id, resolveDelivery: id, deleteDraft: id,
  getMessage: id, getAttachment: id, listMailboxMessages: (input) => input?.mailboxId,
  createRule: (input) => input?.mailboxId, deleteRule: id, setDomainRouting: (input) => input?.domain, releaseMessage: id,
  createWebhook: made, rotateWebhookSecret: id, deleteWebhook: id, retryWebhookDelivery: (input) => input?.eventId,
  createForwarding: (input) => input?.mailboxId, confirmForwarding: id, deleteForwarding: id,
  setMembership: (input) => input?.userId, setMailboxAccess: (input) => input?.userId, createUserToken: (input) => input?.userId, signIn: (input) => input?.email, signOut: () => undefined,
  getInboundMessage: id, updateInboundMessage: id, replyToMessage: (input) => input?.id, forwardMessage: (input) => input?.id,
  addSuppression: address, removeSuppression: address,
  createDomain: domain, verifyDomain: domain, deleteDomain: domain,
  createMailbox: made, deleteMailbox: id, createAlias: made, deleteAlias: id,
  saveTemplate: name, deleteTemplate: name,
  startConnection: made, completeConnection: made, addSmtpConnection: made, addImapConnection: made,
  syncConnection: id, verifyConnection: id, removeConnection: id,
  purge: (input) => input?.before,
  createApiKey: made, rotateApiKey: keyId, revokeApiKey: keyId,
  issueKey: made, rotateKey: id, revokeKey: id,
};

type Maybe<T> = T | Promise<T>;
const then = <T, U>(value: Maybe<T>, next: (value: T) => Maybe<U>): Maybe<U> => (value instanceof Promise ? value.then(next) : next(value as T));

export interface AuditSink {
  // Who is calling, resolved before the action so that a key revoking itself is still named.
  actor(input: any): Maybe<AuditActor | null>;
  record(entry: AuditEntry): Maybe<void>;
}

// Wraps the listed methods of one store. Synchronous methods stay synchronous.
export function audit(store: object, sink: AuditSink): void {
  const methods = store as unknown as Record<string, (input: any) => unknown>;
  for (const [action, pick] of Object.entries(AUDITED)) {
    const method = methods[action]!;
    methods[action] = (input: any) => {
      let found: Maybe<AuditActor | null> = null;
      // An unusable store must fail in the action itself, with its own error.
      try { found = sink.actor(input); } catch { /* reported by the action */ }
      if (found instanceof Promise) found = found.catch(() => null);
      return then(found, (actor) => {
        const write = (result: any, outcome: AuditEntry['outcome']): Maybe<void> => {
          if (!actor) return;
          const target = pick(input, result);
          // The action already happened: losing its record is reported, never turned into a failure that invites a retry.
          const lost = () => { process.emitWarning(`audit record of ${action} was not written`, { code: 'POSTRY_AUDIT_WRITE_FAILED' }); };
          try {
            const written = sink.record({ ...actor, action, outcome, target: typeof target === 'string' ? target.slice(0, 320) : null });
            return written instanceof Promise ? written.catch(lost) : written;
          } catch { lost(); }
        };
        const fail = (error: unknown) => {
          const status = (error as { statusCode?: number }).statusCode;
          return then(write(undefined, status === 401 || status === 403 ? 'denied' : 'failed'), () => { throw error; });
        };
        const done = (result: unknown) => then(write(result, 'ok'), () => result);
        let result: unknown;
        try { result = method.call(store, input); } catch (error) { return fail(error); }
        return result instanceof Promise ? result.then(done, fail) : done(result);
      });
    };
  }
}
