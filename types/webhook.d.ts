export declare function validateWebhook<T>(webhook: T): T | null;
export declare function verifyWebhookSignature(input: { secret: string; timestamp: string; body: string; signature: string; toleranceSeconds?: number; now?: number }): boolean;
export declare function postWebhook(webhook: { url: string; secret: string }, id: string, body: string): Promise<boolean>;
export declare function webhookRetryDelay(attempts: number): number;
