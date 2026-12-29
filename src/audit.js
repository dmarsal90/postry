const made = (_input, result) => result?.id;
const id = (input, result) => input?.id ?? result?.id;
const address = (input) => input?.address;
const domain = (input, result) => input?.domain ?? input?.id ?? result?.domain;
const name = (input) => input?.name;
const keyId = (input) => input?.keyId;
export const AUDITED = {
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
const then = (value, next) => (value instanceof Promise ? value.then(next) : next(value));
// Wraps the listed methods of one store. Synchronous methods stay synchronous.
export function audit(store, sink) {
    const methods = store;
    for (const [action, pick] of Object.entries(AUDITED)) {
        const method = methods[action];
        methods[action] = (input) => {
            let found = null;
            // An unusable store must fail in the action itself, with its own error.
            try {
                found = sink.actor(input);
            }
            catch { /* reported by the action */ }
            if (found instanceof Promise)
                found = found.catch(() => null);
            return then(found, (actor) => {
                const write = (result, outcome) => {
                    if (!actor)
                        return;
                    const target = pick(input, result);
                    // The action already happened: losing its record is reported, never turned into a failure that invites a retry.
                    const lost = () => { process.emitWarning(`audit record of ${action} was not written`, { code: 'POSTRY_AUDIT_WRITE_FAILED' }); };
                    try {
                        const written = sink.record({ ...actor, action, outcome, target: typeof target === 'string' ? target.slice(0, 320) : null });
                        return written instanceof Promise ? written.catch(lost) : written;
                    }
                    catch {
                        lost();
                    }
                };
                const fail = (error) => {
                    const status = error.statusCode;
                    return then(write(undefined, status === 401 || status === 403 ? 'denied' : 'failed'), () => { throw error; });
                };
                const done = (result) => then(write(result, 'ok'), () => result);
                let result;
                try {
                    result = method.call(store, input);
                }
                catch (error) {
                    return fail(error);
                }
                return result instanceof Promise ? result.then(done, fail) : done(result);
            });
        };
    }
}
