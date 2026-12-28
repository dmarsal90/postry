// Delivery logic shared by the SQLite and PostgreSQL backends; each backend only persists the outcome.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { createMimeMessage, type MimeInput } from './mime.js';
import { sendDirectSmtp, sendSmtp, type SmtpError } from './smtp-transport.js';
import type { Awaitable, SmtpTransport } from '../types/common.js';
import type { DeliveryStatusReport } from './dsn.js';

export interface StatusRow { status: string; count?: number | string }
export interface Rejection { recipient: string; code: number; permanent: boolean }
export interface DeliveryOutcome { accepted: string[]; rejected: Rejection[]; uncertain: string[]; errorCode: string | null; hardBounces: string[] }
export interface DeliveryAttempt {
  transport: SmtpTransport; message: MimeInput; messageId: string; reference?: string; recipients: string[];
  markSending: (recipients: string[]) => Awaitable<unknown>; markAccepted: (recipient: string) => Awaitable<unknown>;
}

// Sent as Message-ID and ENVID; a delivery report is only believed if it returns it intact.
export const messageReference = (secret: Buffer | string, messageId: string) => `${messageId}.${createHmac('sha256', secret).update(messageId).digest('hex').slice(0, 32)}`;

export function matchesReference(secret: Buffer | string, report: Pick<DeliveryStatusReport, 'messageId' | 'token'>): boolean {
  const expected = Buffer.from(messageReference(secret, report.messageId));
  const supplied = Buffer.from(`${report.messageId}.${report.token ?? ''}`);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

export const DEFAULT_MAX_ATTEMPTS = 100;
export const DEFAULT_RETRY_WINDOW_MS = 72 * 60 * 60 * 1000;

export function deliveryRetryDelay(transport: Pick<SmtpTransport, 'retryDelayMs'>, attempts: number): number {
  if (transport.retryDelayMs === 0) return 0;
  const base = transport.retryDelayMs ?? 30_000;
  const delay = Math.min(6 * 60 * 60 * 1000, base * (2 ** Math.min(Math.max(0, attempts - 1), 20)));
  return Math.round(delay * (0.8 + Math.random() * 0.4));
}

// The window is checked only after an attempt, so mail queued during an outage still gets one.
export const retriesExhausted = ({ attempts, createdAt, maxAttempts, retryWindowMs }: { attempts: number; createdAt: string | number | Date; maxAttempts: number; retryWindowMs: number }) =>
  attempts >= maxAttempts || Date.now() - new Date(createdAt).getTime() >= retryWindowMs;

export function validateResolution(action: unknown): string {
  if (!['accepted', 'bounced', 'retry'].includes(action as string)) throw Object.assign(new Error('action must be accepted, bounced or retry'), { statusCode: 400 });
  return action === 'retry' ? 'queued' : action as string;
}

// Message status once no recipient is waiting for another attempt.
export function finalStatus({ accepted, bounced, uncertain }: { accepted: unknown; bounced: unknown; uncertain: unknown }): string {
  if (uncertain) return 'delivery_uncertain';
  if (bounced) return accepted ? 'partial_bounce' : 'bounced';
  return 'accepted_by_smtp';
}

export const DSN_OUTCOMES: Record<string, { event: string; recipient: string | null }> = {
  failed: { event: 'delivery.bounced', recipient: 'bounced' },
  delayed: { event: 'delivery.delayed', recipient: null },
  delivered: { event: 'delivery.confirmed_by_dsn', recipient: 'delivered_to_remote' },
};

export function recipientCounts(rows: StatusRow[]) {
  const by = Object.fromEntries(rows.map((row) => [row.status, Number(row.count)]));
  return { queued: by.queued ?? 0, accepted: (by.accepted ?? 0) + (by.delivered_to_remote ?? 0), bounced: by.bounced ?? 0,
    uncertain: by.delivery_uncertain ?? 0, sending: by.sending ?? 0 };
}

// Message status after a delivery report changed one recipient; null keeps the current one.
export function statusAfterReport(action: string, rows: StatusRow[]): string | null {
  if (action === 'failed') return recipientCounts(rows).accepted ? 'partial_bounce' : 'bounced';
  if (action === 'delivered' && rows.every((row) => ['delivered_to_remote', 'bounced'].includes(row.status))) return 'delivered_to_remote';
  return null;
}

// A refusal after DATA is about the content, so only the RCPT ones count against the address.
function addressRefused(error: SmtpError, recipient: string): boolean {
  const atRcpt = error.atRcpt ?? (error.code === 'SMTP_RECIPIENT_REJECTED' ? error.rejected : undefined);
  return atRcpt?.some((item) => item.recipient === recipient) ?? false;
}

// markSending runs just before the bytes leave; markAccepted as soon as a peer confirms.
export async function attemptDelivery({ transport, message, messageId, reference, recipients, markSending, markAccepted }: DeliveryAttempt): Promise<DeliveryOutcome> {
  const accepted: string[] = [];
  const rejected: Rejection[] = [];
  const uncertain: string[] = [];
  let errorCode: string | null = null;
  const hardBounces: string[] = [];
  const reject = (recipient: string, code: number | null | undefined, permanent: boolean) => rejected.push({ recipient, code: code ?? (permanent ? 550 : 451), permanent });
  // Only an answer to RCPT TO speaks about the address. shortcut: a few servers answer 550 for policy reasons; an operator can remove the entry.
  const refused = (recipient: string, code: number, aboutAddress = true) => {
    if (aboutAddress && [550, 551, 553].includes(code)) hardBounces.push(recipient);
    reject(recipient, code, code >= 500);
  };
  let raw;
  try { raw = createMimeMessage(message, { messageId: reference, dkim: transport.dkim }); }
  catch (error) {
    for (const recipient of recipients) reject(recipient, null, true);
    return { accepted, rejected, uncertain, hardBounces, errorCode: (error as SmtpError).code ?? 'MIME_ENCODING_FAILED' };
  }
  const groups = transport.direct ? recipients.map((recipient) => [recipient]) : [recipients];
  for (const group of groups) {
    if (!group.length) continue;
    let transmitting: string[] = [];
    const options = { ...transport, sender: message.from, message: raw, envelopeId: reference ?? messageId,
      beforeData: async (list: string[]) => { await markSending(list); transmitting = list; } };
    try {
      const result = transport.direct
        ? await sendDirectSmtp({ ...options, recipient: group[0]! })
        : await sendSmtp({ ...options, recipients: group });
      for (const recipient of result.accepted) { await markAccepted(recipient); accepted.push(recipient); }
      for (const item of result.rejected) refused(item.recipient, item.code);
    } catch (thrown) {
      const error = thrown as SmtpError;
      errorCode ??= error.code ?? 'SMTP_DELIVERY_FAILURE';
      for (const recipient of group) {
        if (error.deliveryUncertain && transmitting.includes(recipient)) { uncertain.push(recipient); continue; }
        const known = error.rejected?.find((item) => item.recipient === recipient);
        if (known) refused(recipient, known.code, addressRefused(error, recipient));
        else reject(recipient, error.responseCode, !error.deliveryUncertain && error.retryable === false);
      }
    }
  }
  return { accepted, rejected, uncertain, errorCode, hardBounces };
}
