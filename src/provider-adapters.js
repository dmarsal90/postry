const contracts = {
    smtp: ['send'],
    imap: ['listMessages', 'fetchMessage', 'markRead'],
    oauth: ['getAuthorizationUrl', 'exchangeCode', 'refreshToken', 'revokeToken'],
};
export function assertProviderAdapter(kind, adapter) {
    const methods = Object.hasOwn(contracts, kind) ? contracts[kind] : undefined;
    if (!methods)
        throw new TypeError(`unsupported provider adapter kind: ${kind}`);
    if (!adapter || typeof adapter !== 'object')
        throw new TypeError('provider adapter must be an object');
    for (const method of methods) {
        if (typeof adapter[method] !== 'function')
            throw new TypeError(`${kind} provider adapter requires ${method}()`);
    }
    return adapter;
}
export const providerAdapterContracts = Object.freeze(Object.fromEntries(Object.entries(contracts).map(([kind, methods]) => [kind, Object.freeze([...methods])])));
