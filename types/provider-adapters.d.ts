export type ProviderKind = 'smtp' | 'imap' | 'oauth';
export declare function assertProviderAdapter<T extends object>(kind: ProviderKind, adapter: T): T;
export declare const providerAdapterContracts: Readonly<Record<ProviderKind, readonly string[]>>;
