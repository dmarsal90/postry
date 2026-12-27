import type { ApiKeyOwner, ClaimOptions } from './common.js';

export declare class PostgresQueue {
  constructor(options: { connectionString?: string; pool?: any; maxAttempts?: number });
  migrate(): Promise<boolean>;
  enqueue(input: ApiKeyOwner & { payload: Record<string, unknown>; availableAt?: Date; id?: string }): Promise<any>;
  claim(options?: ClaimOptions & { onExhausted?: (client: any, job: any) => Promise<void> }): Promise<any>;
  complete(input: ApiKeyOwner & { jobId: string; workerId: string }): Promise<boolean>;
  fail(input: ApiKeyOwner & { jobId: string; workerId: string; errorCode?: string; retryDelayMs?: number }): Promise<{ status: string; attempts: number } | null>;
  stats(input: ApiKeyOwner): Promise<Record<string, number>>;
  close(): Promise<void>;
}
