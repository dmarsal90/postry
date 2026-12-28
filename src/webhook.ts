// Loopback webhooks shared by both backends: configuration, signing and verification.
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Webhook } from '../types/common.js';

export function validateWebhook(webhook: Webhook | null): Webhook | null {
  if (webhook === null) return null;
  let url;
  try { url = new URL(webhook?.url ?? ''); } catch { throw new TypeError('webhook.url is invalid'); }
  if (url.protocol !== 'http:' || !['127.0.0.1', '::1', 'localhost'].includes(url.hostname) || typeof webhook?.secret !== 'string' || webhook.secret.length < 16 ||
      typeof webhook.tenantId !== 'string' || typeof webhook.projectId !== 'string') {
    throw new TypeError('local webhook requires an http loopback URL and a secret of at least 16 characters');
  }
  return webhook;
}

const sign = (secret: string, timestamp: string | number, body: string) => createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex');

// For receivers: constant-time check that also rejects stale (replayed) requests.
export function verifyWebhookSignature({ secret, timestamp, body, signature, toleranceSeconds = 300, now = Date.now() }: {
  secret: string; timestamp: string | number; body: string; signature: unknown; toleranceSeconds?: number; now?: number;
}): boolean {
  if (!/^\d{1,12}$/.test(String(timestamp)) || Math.abs(now / 1000 - Number(timestamp)) > toleranceSeconds) return false;
  const expected = Buffer.from(`sha256=${sign(secret, timestamp, body)}`);
  const supplied = Buffer.from(String(signature));
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

export async function postWebhook(webhook: Webhook, id: string, body: string): Promise<boolean> {
  const sentAt = String(Math.floor(Date.now() / 1000));
  try {
    const response = await fetch(webhook.url, { method: 'POST', redirect: 'error', headers: {
      'content-type': 'application/json', 'x-postry-event-id': id, 'x-postry-timestamp': sentAt,
      'x-postry-signature': `sha256=${sign(webhook.secret, sentAt, body)}`,
    }, body, signal: AbortSignal.timeout(5000) });
    return response.ok;
  } catch { return false; } // the outcome is persisted by the caller without exposing endpoint details
}

export const webhookRetryDelay = (attempts: number) => Math.min(3_600_000, 1000 * (2 ** Math.min(attempts - 1, 12)));
