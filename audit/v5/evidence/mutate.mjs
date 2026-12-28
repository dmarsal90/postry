// V5 port of the V3 mutation list to the refactored sources, plus the invariants fixed in V4 and V5.
import { cpSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
cpSync('/w', '/tmp/m', { recursive: true });
process.chdir('/tmp/m');
const V3 = (name) => `audit/v3/tests/${name}.audit.mjs`;
const V5 = (name) => `audit/v5/tests/${name}.audit.mjs`;
const H = 'src/http-api.js', N = 'src/inbound-smtp.js', V = 'src/vault.js', A = 'src/domain-auth.js';
const D = 'src/dkim.js', T = 'src/smtp-transport.js', E = 'src/delivery.js', I = 'src/index.js', P = 'src/postgres-store.js';
const M = [
  ['dkim-leading-wsp', D, 'if (pendingSpace) compact[out++] = 32;', 'if (pendingSpace && out) compact[out++] = 32;', V3('dkim')],
  ['dkim-relaxed-empty-body', D, "return mode === 'relaxed' ? Buffer.alloc(0) : CRLF;", 'return CRLF;', V3('dkim')],
  ['dkim-quadratic-trim', D, 'value: line.slice(colon + 1).trim() });', "value: line.slice(colon + 1).replace(/^\\s+|\\s+$/g, '') });", V3('dkim')],
  ['dkim-trailing-crlf', D, "`${header.name.toLowerCase()}:${compact}${signature ? '' : '\\r\\n'}`", '`${header.name.toLowerCase()}:${compact}\\r\\n`', V3('dkim')],
  ['dkim-no-oversign', D, "const names = [...signedHeaders, 'from'];", 'const names = [...signedHeaders];', V3('dkim')],
  ['dkim-two-from', D, "filter((header) => header.name.toLowerCase() === 'from').length !== 1", "filter((header) => header.name.toLowerCase() === 'from').length < 1", V3('dkim')],
  ['dkim-weak-key', D, 'modulusLength < 1024', 'modulusLength < 256', V3('dkim')],
  ['dkim-no-expiry', D, 'if (tags.x !== undefined &&', 'if (false &&', V3('dkim')],
  ['dkim-unbounded-signatures', D, 'const MAX_SIGNATURES = 5;', 'const MAX_SIGNATURES = 1000;', V3('dkim')],
  ['smtp-blocklist-multicast', T, "['224.0.0.0', 3]", "['240.0.0.0', 4]", V3('transport')],
  ['smtp-private-default', T, 'allowPrivateMx = false, ...options', 'allowPrivateMx = true, ...options', V3('transport')],
  ['smtp-uncertain-to-next-mx', T, 'if (error.deliveryUncertain || (', 'if ((', V3('transport')],
  ['smtp-auth-permanent', T, '[530, 534, 535, 538].includes(responseCode)', 'false', V3('transport')],
  ['smtp-no-smtputf8', T, "${utf8 ? ' SMTPUTF8' : ''}", '', V3('transport')],
  ['smtp-no-session-deadline', T, 'sessionTimeoutMs = timeoutMs * 10,', 'sessionTimeoutMs = 1_200_000,', V3('transport')],
  ['delivery-retry-window-before-attempt', E, "return action === 'retry' ? 'queued' : action;", 'return action;', V3('delivery')],
  ['delivery-uncertain-as-retry', E, 'if (error.deliveryUncertain && transmitting.includes(recipient)) { uncertain.push(recipient); continue; }', '', V3('delivery')],
  ['delivery-status-ignores-uncertain', E, "if (uncertain) return 'delivery_uncertain';", '', V3('delivery')],
  ['delivery-accepted-not-persisted', E, 'await markAccepted(recipient); accepted.push', 'accepted.push', V3('delivery')],
  ['dsn-unauthenticated', I, 'if (!report || !matchesReference(this.dsnSecret, report)) return;', 'if (!report) return;', V3('delivery')],
  ['access-expiry-string', I, "const expiry = normalizeInstant(expiresAt, 'expiresAt');", 'const expiry = expiresAt;', V3('access')],
  ['access-no-scopes', I, "if (scope && !key.scopes.split(',').includes(scope)) throw forbidden(scope);", '', V3('access')],
  ['access-no-limits', I, 'if (count >= this.limits[resource]) throw limitReached(resource);', '', V3('access')],
  ['access-test-bypass-with-transport', I, "if (!this.smtpTransport && owner.tenant_id === 'local' && domain.endsWith('.test')) return;", "if (owner.tenant_id === 'local' && domain.endsWith('.test')) return;", V3('access')],
  ['access-existence-oracle', I, "      this.#requireVerifiedDomain(owner, address, 'mailbox');\n", "      if (this.db.prepare('SELECT 1 FROM mailbox_addresses WHERE address=?').get(address)) throw Object.assign(new Error('registered'), { statusCode: 409 });\n      this.#requireVerifiedDomain(owner, address, 'mailbox');\n", V3('access')],
  ['access-no-ip-cap', N, 'if (!connections.admit(session))', 'if (false)', V3('access')],
  ['access-no-quota', I, 'if (used + sealedRaw.length > this.limits.storedBytes) return false;', '', V3('access')],
  ['access-body-before-auth', H, "if (request.method !== 'GET' && url.pathname.startsWith('/api/v1/') && !await authorize(apiKey)) return failure(httpError('unauthorized', 401), requestId);", '', V3('access')],
  ['access-typeerror-400', H, 'error instanceof SyntaxError || error instanceof URIError', 'error instanceof SyntaxError || error instanceof TypeError', V3('access')],
  ['access-no-revocation', I, 'const revoke = misses >= REVALIDATE_MISSES;', 'const revoke = false;', V3('access')],
  ['access-plaintext-at-rest', V, "seal: (text, context) => {", "seal: (text, context) => { return text;", V3('access')],
  ['poison-job-reclaimed', I, "lease_expires_at<=? AND attempts>=?\").all(current, maxAttempts)", "lease_expires_at<=? AND attempts>?\").all(current, maxAttempts)", V3('gaps')],
  ['restore-stale-wal', I, "if (['-wal', '-shm', '-journal'].some(", 'if ([].some(', V3('gaps')],
  ['pg-scopes', P, "if (scope && !key.scopes.split(',').includes(scope)) throw forbidden(scope);", '', V3('access')],
  ['pg-limits', P, 'if (count >= this.limits[resource]) throw limitReached(resource);', '', V3('access')],
  ['pg-poison-job', 'src/postgres-queue.js', 'AND attempts>=$1 FOR UPDATE SKIP LOCKED', 'AND attempts>$1 FOR UPDATE SKIP LOCKED', V3('gaps')],
  ['pg-plaintext-send', P, "this.vault.seal(message.text, encryptionContext('messages', messageId, 'text_body', owner.tenantId, owner.projectId))", 'message.text', V5('contract')],
  ['dsn-quadratic-content-type', 'src/dsn.js', 'if (!isReport) return null;', "if (!/^Content-Type:[^\\r\\n]*multipart\\/report[^\\r\\n]*report-type=delivery-status/im.test(unfolded)) return null;", V3('fuzz')],
  ['capture-not-delivered', I, 'this.#deliverToLocalMailboxes(job, current);', '', V3('capture')],
  ['pg-capture-not-delivered', P, "if (status === 'captured_local') await this.#deliverToLocalMailboxes(client, { tenantId, projectId }, updated.rows[0]);", '', V3('capture')],
  ['webhook-replay-accepted', 'src/webhook.js', 'Math.abs(now / 1000 - Number(timestamp)) > toleranceSeconds', 'false', V3('gaps')],
  ['pg-dsn-ignored', P, 'await this.#applyDsn(client, report, tenantId, projectId);', '', V3('gaps')],
  ['pg-dsn-unauthenticated', P, 'if (!report || !matchesReference(await this.#dsnKey(), report)) return;', 'if (!report) return;', V3('gaps')],
  ['vault-literal-prefix', V, 'return looksStored(text) ? `${LITERAL_PREFIX}${text}` : text;', 'return text;', V5('contract')],
  ['lease-no-event', I, "type: `message.${status}`, data: { messageId: dead.message_id, status, code: 'lease_expired' } });", "type: `ignored.${status}`, data: {} });", V5('contract')],
  ['pg-dispatch-rows', P, 'const rows = await this.#transaction(async (client) => {', 'const { rows } = await this.#transaction(async (client) => {', 'test/postgres-queue.test.js'],
  ['spf-ip6-prefix', A, "cidr6 === undefined && isIP(argument) === version && inCidr(candidate, argument, cidr4)", "cidr6 === undefined && isIP(argument) === version && inCidr(candidate, argument, version === 4 ? cidr4 : undefined)", V5('protocol')],
  ['spf-limit-temperror', A, "result = error.code === 'SPF_LOOKUP_LIMIT' ? 'permerror' : 'temperror';", "result = 'temperror';", V5('protocol')],
  ['smtp-dmarc-reject', N, "if (results.dmarc.policy === 'reject' && results.dmarc.result !== 'pass')", 'if (false)', V5('contract')],
  ['smtp-rate-limit', N, 'if (count > maxMessagesPerMinutePerIp)', 'if (false)', V5('contract')],
  ['dsn-status-after-report', I, 'const status = statusAfterReport(report.action, this.#recipientRows(scope));', "const status = 'delivered_to_remote';", V5('contract')],
  ['page-cursor-timestamp-only', 'src/rules.js', 'export function pageCursor(before, beforeId) {', 'export function pageCursor(before, beforeId) { beforeId = undefined;', V5('contract')],
];
const only = process.argv.slice(2);
let survived = 0;
for (const [id, file, find, replace, tests] of M) {
  if (only.length && !only.includes(id)) continue;
  const original = readFileSync(file, 'utf8');
  const count = original.split(find).length - 1;
  if (count !== 1) { console.log(`NOT_APPLIED\t${id}\tmatches=${count}`); survived += 1; continue; }
  writeFileSync(file, original.replace(find, () => replace));
  const run = spawnSync(process.execPath, ['--test', '--test-concurrency=1', '--test-timeout=40000', tests], { encoding: 'utf8', timeout: 150_000, maxBuffer: 1 << 26 });
  writeFileSync(file, original);
  const failing = [...(run.stdout ?? '').matchAll(/^not ok \d+ - (.*)$/gm)].map((match) => match[1]);
  const killed = run.status !== 0;
  if (!killed) survived += 1;
  console.log(`${killed ? 'KILLED' : 'SURVIVED'}\t${id}\t${tests}\t${failing.slice(0, 3).join(' | ') || (killed ? `exit=${run.status} signal=${run.signal}` : '')}`);
}
const clean = spawnSync(process.execPath, ['--test', '--test-concurrency=1', 'audit/v3/tests/*.audit.mjs', 'audit/v5/tests/*.audit.mjs'], { encoding: 'utf8', timeout: 600_000, maxBuffer: 1 << 26 });
console.log(`restored tree: exit=${clean.status} ${(clean.stdout.match(/^# (pass|fail) \d+/gm) ?? []).join(' ')}`);
console.log(`survivors: ${survived}`);
