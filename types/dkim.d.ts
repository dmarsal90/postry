import type { DkimSigner } from './common.js';

export declare function createDkimSigner(options: { domain: string; selector: string; privateKey: string | Buffer | import('node:crypto').KeyObject; headers?: string[]; canonicalization?: string }): DkimSigner;
export declare function verifyDkim(raw: string | Buffer, options?: { resolveTxt?: (name: string) => Promise<string[][]> }): Promise<{ status: string; reason?: string | null; domain?: string; selector?: string }>;
