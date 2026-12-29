// Loopback HTTP adapter shared by both backends.
import { MAX_ATTACHMENTS_BYTES } from './attachment-rules.js';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Listener, ListenOptions, MailStore, Metrics, RenderInput, SuppressionInput } from '../types/common.js';
import { httpError, MAX_MESSAGE_BYTES } from './rules.js';
import { failureLimiter } from './access.js';

const DASHBOARD_FILES = new Map<string, [string, string]>([
  ['/dashboard', ['../dashboard/index.html', 'text/html; charset=utf-8']],
  ['/dashboard.js', ['../dashboard/dashboard.js', 'text/javascript; charset=utf-8']],
  ['/dashboard.css', ['../dashboard/dashboard.css', 'text/css; charset=utf-8']],
]);
const DASHBOARD_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
const BODY_LIMIT = MAX_MESSAGE_BYTES + 8192;
// A message plus its attachments in base64.
const SEND_LIMIT = BODY_LIMIT + Math.ceil(MAX_ATTACHMENTS_BYTES / 3) * 4;

export type Closer = () => Promise<void>;
interface ApiOptions { mode: string; maxAuthFailuresPerMinute?: number; authorize: (apiKey: string | undefined, ip: string) => unknown }
interface Context { apiKey: any; query: URLSearchParams; params: string[]; idempotencyKey: any; body: () => Promise<any> }
type Route = [string, RegExp, (store: MailStore, context: Context) => unknown, (number | ((result: any) => number))?, number?];

const paging = ({ query }: Context) => ({
  limit: Number(query.get('limit') ?? 50),
  before: query.get('before') ?? undefined,
  beforeId: query.get('beforeId') ?? undefined,
});
const filters = ({ query }: Context) => {
  const unread = query.get('unread');
  return { ...Object.fromEntries(['folder', 'label', 'from', 'subject', 'since', 'until'].flatMap((name) => (query.has(name) ? [[name, query.get(name)!]] : []))),
    ...(unread === null ? {} : { unread: unread === 'true' ? true : unread === 'false' ? false : unread as unknown as boolean }) };
};
const listOf = async (data: unknown) => ({ data: await data });

// Prometheus text format. Label values are Postry's own status names.
function exposition(metrics: Metrics): string {
  return ([['postry_queue_jobs', metrics.queue], ['postry_delivery_recipients', metrics.deliveries], ['postry_webhook_events', metrics.webhooks], ['postry_webhook_deliveries', metrics.webhookDeliveries]] as const)
    .map(([name, counts]) => [`# TYPE ${name} gauge`, ...Object.entries(counts).map(([status, count]) => `${name}{status="${status}"} ${count}`)].join('\n')).join('\n') + '\n';
}

// [method, path, handler, success status, body limit]
const ROUTES: Route[] = [
  ['GET', /^domains$/, (s, c) => listOf(s.listDomains({ apiKey: c.apiKey }))],
  ['POST', /^domains$/, async (s, c) => s.createDomain({ apiKey: c.apiKey, domain: (await c.body()).domain }), 201],
  ['POST', /^domains\/([^/]+)\/verify$/, (s, c) => s.verifyDomain({ apiKey: c.apiKey, domain: c.params[0] })],
  ['GET', /^mailboxes$/, (s, c) => listOf(s.listMailboxes({ apiKey: c.apiKey, ...paging(c) }))],
  ['POST', /^mailboxes$/, async (s, c) => s.createMailbox({ apiKey: c.apiKey, address: (await c.body()).address }), 201, 8192],
  ['GET', /^mailboxes\/([^/]+)\/messages$/, (s, c) => listOf(s.listMailboxMessages({ apiKey: c.apiKey, mailboxId: c.params[0]!, ...paging(c), ...filters(c) }))],
  ['GET', /^mailboxes\/([^/]+)\/folders$/, (s, c) => listOf(s.listFolders({ apiKey: c.apiKey, mailboxId: c.params[0]! }))],
  ['POST', /^sessions$/, async (s, c) => { const { projectId, email, password } = await c.body(); return s.signIn({ projectId, email, password }); }, 201, 4096],
  ['DELETE', /^sessions$/, (s, c) => s.signOut({ apiKey: c.apiKey })],
  ['GET', /^webhooks$/, async (s, c) => ({ data: await s.listWebhooks({ apiKey: c.apiKey }) })],
  ['POST', /^webhooks$/, async (s, c) => s.createWebhook({ apiKey: c.apiKey, url: (await c.body()).url as string }), 201, 4096],
  ['POST', /^webhooks\/([^/]+)\/rotate$/, (s, c) => s.rotateWebhookSecret({ apiKey: c.apiKey, id: c.params[0]! })],
  ['DELETE', /^webhooks\/([^/]+)$/, (s, c) => s.deleteWebhook({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^webhooks\/([^/]+)\/deliveries$/, (s, c) => listOf(s.listWebhookDeliveries({ apiKey: c.apiKey, id: c.params[0]!, status: c.query.get('status') ?? undefined, ...paging(c) }))],
  ['POST', /^webhooks\/([^/]+)\/deliveries\/([^/]+)\/retry$/, (s, c) => s.retryWebhookDelivery({ apiKey: c.apiKey, id: c.params[0]!, eventId: c.params[1]! })],
  ['GET', /^forwardings$/, async (s, c) => ({ data: await s.listForwardings({ apiKey: c.apiKey }) })],
  ['POST', /^forwardings$/, async (s, c) => { const { mailboxId, address } = await c.body(); return s.createForwarding({ apiKey: c.apiKey, mailboxId, address }); }, 201, 4096],
  ['POST', /^forwardings\/([^/]+)\/confirm$/, async (s, c) => { const { code } = await c.body(); return s.confirmForwarding({ apiKey: c.apiKey, id: c.params[0]!, code }); }, 200, 4096],
  ['DELETE', /^forwardings\/([^/]+)$/, (s, c) => s.deleteForwarding({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^rules$/, async (s, c) => ({ data: await s.listRules({ apiKey: c.apiKey }) })],
  ['POST', /^rules$/, async (s, c) => { const { mailboxId, from, subject, folder, labels, read, quarantine } = await c.body(); return s.createRule({ apiKey: c.apiKey, mailboxId, from, subject, folder, labels, read, quarantine }); }, 201, 8192],
  ['DELETE', /^rules\/([^/]+)$/, (s, c) => s.deleteRule({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^domain-routing$/, async (s, c) => ({ data: await s.listDomainRouting({ apiKey: c.apiKey }) })],
  ['POST', /^domain-routing$/, async (s, c) => { const { domain, catchAllMailboxId, postmasterMailboxId } = await c.body(); return s.setDomainRouting({ apiKey: c.apiKey, domain, catchAllMailboxId, postmasterMailboxId }); }, 200, 8192],
  ['POST', /^inbound\/([^/]+)\/release$/, (s, c) => s.releaseMessage({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^inbound\/([^/]+)$/, (s, c) => s.getInboundMessage({ apiKey: c.apiKey, id: c.params[0]! })],
  ['PATCH', /^inbound\/([^/]+)$/, async (s, c) => { const { read, folder, labels } = await c.body(); return s.updateInboundMessage({ apiKey: c.apiKey, id: c.params[0]!, read, folder, labels }); }, 200, 8192],
  ['POST', /^inbound\/([^/]+)\/reply$/, async (s, c) => { const { from, text, html, replyAll, idempotencyKey } = await c.body(); return s.replyToMessage({ apiKey: c.apiKey, id: c.params[0]!, from, text, html, replyAll, idempotencyKey: (c.idempotencyKey ?? idempotencyKey) as string | undefined }); }, 202, SEND_LIMIT],
  ['POST', /^inbound\/([^/]+)\/forward$/, async (s, c) => { const { from, to, text, idempotencyKey } = await c.body(); return s.forwardMessage({ apiKey: c.apiKey, id: c.params[0]!, from, to, text, idempotencyKey: (c.idempotencyKey ?? idempotencyKey) as string | undefined }); }, 202, SEND_LIMIT],
  ['GET', /^mailboxes\/([^/]+)\/threads$/, (s, c) => listOf(s.listThreads({ apiKey: c.apiKey, mailboxId: c.params[0], limit: paging(c).limit }))],
  ['POST', /^mailboxes\/([^/]+)\/aliases$/, async (s, c) => s.createAlias({ apiKey: c.apiKey, mailboxId: c.params[0], address: (await c.body()).address }), 201],
  ['GET', /^keys$/, (s, c) => listOf(s.listKeys({ apiKey: c.apiKey, ...paging(c) }))],
  ['POST', /^keys$/, async (s, c) => { const { name, scopes, expiresAt, allowedSenders, allowedIps } = await c.body(); return s.issueKey({ apiKey: c.apiKey, name, scopes, expiresAt, allowedSenders, allowedIps }); }, 201, 16_384],
  ['POST', /^keys\/([^/]+)\/rotate$/, (s, c) => s.rotateKey({ apiKey: c.apiKey, id: c.params[0]! }), 201],
  ['DELETE', /^keys\/([^/]+)$/, (s, c) => s.revokeKey({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^deliveries$/, (s, c) => listOf(s.listDeliveries({ apiKey: c.apiKey, ...paging(c), status: c.query.get('status') ?? undefined }))],
  ['GET', /^metrics$/, async (s, c) => exposition(await s.metrics({ apiKey: c.apiKey }))],
  ['GET', /^messages\/([^/]+)$/, (s, c) => s.getMessage({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^messages\/([^/]+)\/events$/, (s, c) => listOf(s.listEvents({ apiKey: c.apiKey, ...paging(c), messageId: c.params[0]! }))],
  ['GET', /^messages$/, (s, c) => listOf(s.listMessages({ apiKey: c.apiKey, ...paging(c) }))],
  ['POST', /^messages$/, async (s, c) => {
    const input = await c.body();
    return s.send({ ...input, apiKey: c.apiKey, idempotencyKey: c.idempotencyKey ?? input.idempotencyKey });
  }, (result: { duplicate: boolean }) => (result.duplicate ? 200 : 202), SEND_LIMIT],
  ['GET', /^messages\/([^/]+)\/attachments$/, (s, c) => listOf(s.listAttachments({ apiKey: c.apiKey, id: c.params[0] }))],
  ['GET', /^messages\/([^/]+)\/attachments\/([^/]+)$/, async (s, c) => {
    if (!/^\d{1,3}$/.test(c.params[1])) throw httpError('attachment not found', 404);
    const found = await s.getAttachment({ apiKey: c.apiKey, id: c.params[0], index: Number(c.params[1]) });
    return { ...found, content: found.content.toString('base64') };
  }],
  ['POST', /^messages\/([^/]+)\/cancel$/, (s, c) => s.cancel({ apiKey: c.apiKey, id: c.params[0] })],
  ['POST', /^messages\/([^/]+)\/resolve$/, async (s, c) => s.resolveDelivery({ apiKey: c.apiKey, id: c.params[0], action: (await c.body()).action }), 200, 1024],
  ['POST', /^messages\/([^/]+)\/replay$/, (s, c) => s.replay({ apiKey: c.apiKey, id: c.params[0] }), 202],
  ['GET', /^audit-events$/, (s, c) => listOf(s.listAuditEvents({ apiKey: c.apiKey, ...paging(c) }))],
  ['GET', /^(?:connections|providers)$/, (s, c) => listOf(s.listConnections({ apiKey: c.apiKey }))],
  ['POST', /^connections$/, async (s, c) => { const { provider, redirectUri } = await c.body(); return s.startConnection({ apiKey: c.apiKey, provider, redirectUri }); }, 201, 2048],
  ['POST', /^connections\/smtp$/, async (s, c) => { const { address, host, port, secure, username, password, oauth2 } = await c.body(); return s.addSmtpConnection({ apiKey: c.apiKey, address, host, port, secure, username, password, oauth2 }); }, 201, 8192],
  ['POST', /^connections\/imap$/, async (s, c) => { const { address, host, port, secure, username, password, oauth2, folder, mailboxId } = await c.body(); return s.addImapConnection({ apiKey: c.apiKey, address, host, port, secure, username, password, oauth2, folder, mailboxId }); }, 201, 8192],
  ['POST', /^connections\/([^/]+)\/sync$/, async (s, c) => { const { limit } = await c.body(); return s.syncConnection({ apiKey: c.apiKey, id: c.params[0]!, limit }); }, 200, 1024],
  ['POST', /^connections\/complete$/, async (s, c) => { const { state, code } = await c.body(); return s.completeConnection({ apiKey: c.apiKey, state, code }); }, 200, 8192],
  ['POST', /^connections\/([^/]+)\/verify$/, (s, c) => s.verifyConnection({ apiKey: c.apiKey, id: c.params[0]! })],
  ['DELETE', /^connections\/([^/]+)$/, (s, c) => s.removeConnection({ apiKey: c.apiKey, id: c.params[0]! })],
  ['GET', /^suppressions$/, (s, c) => listOf(s.listSuppressions({ apiKey: c.apiKey, limit: paging(c).limit, after: c.query.get('after') ?? undefined }))],
  ['POST', /^suppressions$/, async (s, c) => { const { address, reason } = await c.body(); return s.addSuppression({ apiKey: c.apiKey, address, reason } as SuppressionInput); }, 201, 1024],
  ['DELETE', /^suppressions\/([^/]+)$/, (s, c) => s.removeSuppression({ apiKey: c.apiKey, address: c.params[0] })],
  ['GET', /^drafts$/, (s, c) => listOf(s.listDrafts({ apiKey: c.apiKey, ...paging(c) }))],
  ['POST', /^drafts$/, async (s, c) => s.saveDraft({ ...await c.body(), apiKey: c.apiKey }), 201],
  ['POST', /^drafts\/([^/]+)\/send$/, (s, c) => s.sendDraft({ apiKey: c.apiKey, id: c.params[0], idempotencyKey: c.idempotencyKey }), 202],
  ['POST', /^templates$/, async (s, c) => s.saveTemplate({ ...await c.body(), apiKey: c.apiKey }), 201],
  ['POST', /^templates\/([^/]+)\/render$/, async (s, c) => {
    const { version, variables = {} } = await c.body();
    return s.renderTemplate({ apiKey: c.apiKey, name: c.params[0], version, variables } as RenderInput);
  }],
  ['GET', /^templates\/([^/]+)\/versions$/, (s, c) => listOf(s.listTemplateVersions({ apiKey: c.apiKey, name: c.params[0] }))],
  ['GET', /^events$/, (s, c) => listOf(s.listEvents({ apiKey: c.apiKey, ...paging(c) }))],
  ['GET', /^queue$/, (s, c) => listOf(s.queueStats({ apiKey: c.apiKey }))],
  ['POST', /^purge$/, async (s, c) => s.purge({ apiKey: c.apiKey, before: (await c.body()).before }), 200, 1024],
  ['DELETE', /^mailboxes\/([^/]+)$/, (s, c) => s.deleteMailbox({ apiKey: c.apiKey, id: c.params[0] })],
  ['DELETE', /^aliases\/([^/]+)$/, (s, c) => s.deleteAlias({ apiKey: c.apiKey, id: c.params[0] })],
  ['DELETE', /^domains\/([^/]+)$/, (s, c) => s.deleteDomain({ apiKey: c.apiKey, domain: c.params[0] })],
  ['DELETE', /^drafts\/([^/]+)$/, (s, c) => s.deleteDraft({ apiKey: c.apiKey, id: c.params[0] })],
  ['DELETE', /^templates\/([^/]+)$/, (s, c) => s.deleteTemplate({ apiKey: c.apiKey, name: c.params[0] })],
];

async function readJson(request: IncomingMessage, limit: number): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) throw httpError('request exceeds limit', 413);
    chunks.push(chunk);
  }
  const value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw httpError('request body must be a JSON object');
  return value;
}

const ERROR_CODES: Record<number, string> = { 401: 'unauthorized', 413: 'payload_too_large' };

function failure(error: any, requestId: string): [number, unknown] {
  const status = error.statusCode ?? (error instanceof SyntaxError || error instanceof URIError ? 400 : 500);
  return [status, { error: { code: ERROR_CODES[status] ?? 'request_failed', message: status === 500 ? 'internal error' : error.message }, requestId }];
}

function matchRoute(method: string | undefined, pathname: string) {
  if (!pathname.startsWith('/api/v1/')) return null;
  const path = pathname.slice('/api/v1/'.length);
  for (const [verb, pattern, run, status = 200, limit = BODY_LIMIT] of ROUTES) {
    const match = verb === method ? pattern.exec(path) : null;
    if (match) return { run, status, limit, raw: match.slice(1) };
  }
  return null;
}

async function respond(store: MailStore, { mode, authorize }: ApiOptions, failures: ReturnType<typeof failureLimiter>, request: IncomingMessage, url: URL, requestId: string): Promise<[number, unknown]> {
  if (request.method === 'GET' && url.pathname === '/api/v1/health') return [200, { status: 'ok', mode }];
  // Says only whether the database answers; like health, it needs no key.
  if (request.method === 'GET' && url.pathname === '/api/v1/ready') {
    try { await store.ready(); return [200, { status: 'ready' }]; }
    catch { return [503, { status: 'unavailable' }]; }
  }
  const header = request.headers.authorization ?? '';
  const apiKey = header.startsWith('Bearer ') ? header.slice(7) : undefined;
  const ip = request.socket.remoteAddress ?? 'unknown';
  if (failures.blocked(ip)) return failure(httpError('too many failed sign-ins from this address', 429), requestId);
  const route = matchRoute(request.method, url.pathname);
  // Writes are authenticated before any body is read, and every route also checks where the key may be used from.
  const signingIn = request.method === 'POST' && url.pathname === '/api/v1/sessions';
  if (!signingIn && (route || request.method !== 'GET') && url.pathname.startsWith('/api/v1/') && !await authorize(apiKey, ip)) return failure(httpError('unauthorized', 401), requestId);
  if (!route) return [404, { error: { code: 'not_found', message: 'route not found' }, requestId }];
  const result = await route.run(store, {
    apiKey, query: url.searchParams, params: route.raw.map(decodeURIComponent),
    idempotencyKey: request.headers['idempotency-key'], body: () => readJson(request, route.limit),
  });
  return [typeof route.status === 'function' ? route.status(result) : route.status, result];
}

export function createApiServer(store: MailStore, options: ApiOptions): Server {
  const failures = failureLimiter(options.maxAuthFailuresPerMinute ?? 30);
  return createServer(async (request: IncomingMessage, response: ServerResponse) => {
    const requestId = randomUUID();
    const sendJson = (status: number, body: unknown) => {
      // Only the metrics are text.
      const text = typeof body === 'string';
      response.writeHead(status, { 'content-type': text ? 'text/plain; version=0.0.4; charset=utf-8' : 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-request-id': requestId });
      response.end(text ? body : JSON.stringify(body));
    };
    try {
      const url = URL.parse(request.url ?? '/', 'http://127.0.0.1');
      if (!url) return sendJson(400, { error: { code: 'request_failed', message: 'invalid request target' }, requestId });
      const dashboard = request.method === 'GET' ? DASHBOARD_FILES.get(url.pathname) : undefined;
      if (dashboard) {
        response.writeHead(200, { 'content-type': dashboard[1], 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-security-policy': DASHBOARD_CSP });
        return response.end(readFileSync(new URL(dashboard[0], import.meta.url)));
      }
      const [status, body] = await respond(store, options, failures, request, url, requestId);
      if (status === 401) failures.record(request.socket.remoteAddress ?? 'unknown');
      sendJson(status, body);
    } catch (error: any) {
      if (error.statusCode === 401) failures.record(request.socket.remoteAddress ?? 'unknown');
      sendJson(...failure(error, requestId));
    }
  });
}

export function listenServer(server: Server, { host, port }: Required<ListenOptions>, listeners: Set<Closer>): Promise<Listener> {
  return new Promise<Listener>((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.removeListener('error', reject);
      let closed = false;
      const close = () => new Promise<void>((resolveClose, rejectClose) => {
        if (closed || !server.listening) {
          closed = true;
          listeners.delete(close);
          return resolveClose();
        }
        server.close((error) => {
          closed = true;
          listeners.delete(close);
          if (error) rejectClose(error);
          else resolveClose();
        });
      });
      listeners.add(close);
      resolveListen({ host, port: (server.address() as AddressInfo).port, close });
    });
  });
}
