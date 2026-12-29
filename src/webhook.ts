// Webhooks shared by both backends: the configured loopback one, the HTTPS destinations of each project, signing and verification.
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { isIP } from 'node:net';
import { httpError } from './rules.js';
import { blockedAddress } from './smtp-transport.js';
import type { Webhook, WebhookDestinationOptions } from '../types/common.js';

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
  // While a secret is being rotated the header carries one signature per secret, separated by commas.
  return String(signature).slice(0, 200).split(',').some((candidate) => {
    const supplied = Buffer.from(candidate);
    return supplied.length === expected.length && timingSafeEqual(supplied, expected);
  });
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

export const MAX_WEBHOOKS = 10;
export const MAX_DELIVERY_ATTEMPTS = 8;
const SECRET_OVERLAP_MS = 24 * 60 * 60 * 1000;

export interface Secrets { current: string; previous?: string; previousUntil?: number }
export const newWebhookSecret = () => `whsec_${randomBytes(32).toString('base64url')}`;
// The replaced secret keeps signing for a day, so a receiver can switch without losing events.
export const rotatedSecrets = ({ current }: Secrets): Secrets => ({ current: newWebhookSecret(), previous: current, previousUntil: Date.now() + SECRET_OVERLAP_MS });

export function destinationUrl(value: unknown): string {
  let url;
  try { url = new URL(typeof value === 'string' && value.length <= 2048 ? value : ''); } catch { throw httpError('url is invalid'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw httpError('url must be https, without credentials or fragment');
  return url.href;
}

// 30 s, 2 min, 8 min, 32 min, about 2 h, then 6 h: a destination can be down for most of a day before a delivery is given up.
export const deliveryRetryDelay = (attempts: number) => Math.min(6 * 60 * 60 * 1000, 30_000 * (4 ** Math.min(attempts - 1, 6)));

// The name is resolved here and the connection goes to the address that was checked, so DNS cannot swap it afterwards.
export async function sendToDestination(target: string, secrets: Secrets, id: string, body: string, { allowPrivate = false, ca }: WebhookDestinationOptions = {}): Promise<{ ok: boolean; code: number | null }> {
  try {
    const url = new URL(target);
    const name = url.hostname.replace(/^\[|\]$/g, '');
    const addresses = await lookup(name, { all: true, verbatim: true });
    if (!addresses.length || (!allowPrivate && addresses.some(({ address }) => blockedAddress(address)))) return { ok: false, code: null };
    const sentAt = String(Math.floor(Date.now() / 1000));
    const keys = [secrets.current, ...(secrets.previous && (secrets.previousUntil ?? 0) > Date.now() ? [secrets.previous] : [])];
    const code = await new Promise<number>((resolve, reject) => {
      // Redirects are not followed, and the response body is never read.
      const outgoing = request({ method: 'POST', host: addresses[0]!.address, port: url.port || 443, path: `${url.pathname}${url.search}`,
        servername: isIP(name) ? '' : name, agent: false, ca, rejectUnauthorized: true, signal: AbortSignal.timeout(5000),
        headers: { host: url.host, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), 'x-postry-event-id': id, 'x-postry-timestamp': sentAt,
          'x-postry-signature': keys.map((key) => `sha256=${sign(key, sentAt, body)}`).join(',') } }, (response) => {
        resolve(response.statusCode ?? 0);
        outgoing.destroy();
      });
      outgoing.on('error', reject);
      outgoing.end(body);
    });
    return { ok: code >= 200 && code < 300, code };
  } catch { return { ok: false, code: null }; } // the outcome is persisted by the caller without exposing endpoint details
}
