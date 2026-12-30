// Webhooks shared by both backends: the configured loopback one, the HTTPS destinations of each project, signing and verification.
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { request } from 'node:https';
import { isIP } from 'node:net';
import { failureLimiter } from './access.js';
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

// Deliveries in flight per destination and process: a slow one holds up only itself.
export const PER_DESTINATION = 5;
const MAX_ANSWER_BYTES = 1024;

// The name is resolved here and the connection goes to the address that was checked, so DNS cannot swap it afterwards.
// Redirects are not followed. `answer` is how much of the response body to keep, none by default.
async function post(target: string, secrets: Secrets, id: string, body: string, { allowPrivate = false, ca }: WebhookDestinationOptions, answer = 0): Promise<{ code: number | null; text: string }> {
  try {
    const url = new URL(target);
    const name = url.hostname.replace(/^\[|\]$/g, '');
    const addresses = await lookup(name, { all: true, verbatim: true });
    if (!addresses.length || (!allowPrivate && addresses.some(({ address }) => blockedAddress(address)))) return { code: null, text: '' };
    const sentAt = String(Math.floor(Date.now() / 1000));
    const keys = [secrets.current, ...(secrets.previous && (secrets.previousUntil ?? 0) > Date.now() ? [secrets.previous] : [])];
    return await new Promise((resolve, reject) => {
      const outgoing = request({ method: 'POST', host: addresses[0]!.address, port: url.port || 443, path: `${url.pathname}${url.search}`,
        servername: isIP(name) ? '' : name, agent: false, ca, rejectUnauthorized: true, signal: AbortSignal.timeout(5000),
        headers: { host: url.host, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), 'x-postry-event-id': id, 'x-postry-timestamp': sentAt,
          'x-postry-signature': keys.map((key) => `sha256=${sign(key, sentAt, body)}`).join(',') } }, (response) => {
        const chunks: Buffer[] = [];
        let size = 0;
        const done = () => { resolve({ code: response.statusCode ?? 0, text: Buffer.concat(chunks).toString('utf8') }); outgoing.destroy(); };
        if (!answer) return done();
        response.on('data', (chunk: Buffer) => { chunks.push(chunk); size += chunk.length; if (size >= answer) done(); });
        response.on('end', done);
        response.on('error', reject);
      });
      outgoing.on('error', reject);
      outgoing.end(body);
    });
  } catch { return { code: null, text: '' }; } // the outcome is persisted by the caller without exposing endpoint details
}

export async function sendToDestination(target: string, secrets: Secrets, id: string, body: string, options: WebhookDestinationOptions = {}): Promise<{ ok: boolean; code: number | null }> {
  const { code } = await post(target, secrets, id, body, options);
  return { ok: code !== null && code >= 200 && code < 300, code };
}

const verifications = new WeakMap<object, ReturnType<typeof failureLimiter>>();

// A destination proves it wants the events by answering with the challenge, so nobody can aim them at a third party.
// Attempts are limited per project, and the refusal says nothing about what the other end answered.
export async function verifyDestination(store: object, project: string, target: string, secret: string, options: WebhookDestinationOptions = {}): Promise<void> {
  let limiter = verifications.get(store);
  if (!limiter) verifications.set(store, limiter = failureLimiter(10));
  if (limiter.blocked(project)) throw httpError('too many webhook verifications, try again in a minute', 429);
  limiter.record(project);
  const challenge = randomBytes(24).toString('base64url');
  const id = randomUUID();
  const { code, text } = await post(target, { current: secret }, id, JSON.stringify({ id, type: 'webhook.verification', challenge }), options, MAX_ANSWER_BYTES);
  if (code === null || code < 200 || code >= 300 || !text.includes(challenge)) throw httpError('the url did not answer the verification challenge');
}

// Posts the claimed rows in parallel. Each destination is free again as soon as its own rows are done, not the whole batch.
export async function postClaimed<Row extends { webhookId: string }>(rows: Row[], busy: Set<string>, send: (row: Row) => Promise<boolean>): Promise<number> {
  const left = new Map<string, number>();
  for (const { webhookId } of rows) {
    busy.add(webhookId);
    left.set(webhookId, (left.get(webhookId) ?? 0) + 1);
  }
  const sent = await Promise.all(rows.map(async (row) => {
    try { return await send(row); }
    finally {
      left.set(row.webhookId, left.get(row.webhookId)! - 1);
      if (!left.get(row.webhookId)) busy.delete(row.webhookId);
    }
  }));
  return sent.filter(Boolean).length;
}
