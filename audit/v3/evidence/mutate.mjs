// Reintroduces one defect at a time in a disposable copy and requires the named tests to fail.
import { cpSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
cpSync('/w', '/tmp/m', { recursive: true });
process.chdir('/tmp/m');
const V3 = (name) => `audit/v3/tests/${name}.audit.mjs`;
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
  ['smtp-auth-permanent', T, '[530, 534, 535, 538].includes(error.responseCode)', 'false', V3('transport')],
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
  ['access-no-ip-cap', I, 'if (!connections.admit(session))', 'if (false)', V3('access')],
  ['access-no-quota', I, 'if (used + raw.length > this.limits.storedBytes) throw', 'if (false) throw', V3('access')],
  ['access-body-before-auth', I, "if (req.method !== 'GET' && req.url?.startsWith('/api/v1/') && !this.#authenticate(apiKey)) {", 'if (false) {', V3('access')],
  ['access-typeerror-400', I, "error.statusCode ?? (error instanceof SyntaxError ? 400 : 500);\n          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : status === 413", "error.statusCode ?? (error instanceof SyntaxError || error instanceof TypeError ? 400 : 500);\n          return sendJson(status, { error: { code: status === 401 ? 'unauthorized' : status === 413", V3('access')],
  ['access-no-revocation', I, 'const revoke = misses >= REVALIDATE_MISSES;', 'const revoke = false;', V3('access')],
  ['access-plaintext-at-rest', 'src/vault.js', 'seal: (text) => (config ? encrypt(Buffer.from(text, \'utf8\')) : text),', 'seal: (text) => text,', V3('access')],
  ['poison-job-reclaimed', I, 'WHERE status=\'processing\' AND lease_expires_at<=? AND attempts>=?").all(current, DEFAULT_MAX_ATTEMPTS)', 'WHERE status=\'processing\' AND lease_expires_at<=? AND attempts>?").all(current, DEFAULT_MAX_ATTEMPTS)', V3('gaps')],
  ['restore-stale-wal', I, "if (['-wal', '-shm', '-journal'].some(", 'if ([].some(', V3('gaps')],
  ['pg-scopes', P, "if (scope && !key.scopes.split(',').includes(scope)) throw forbidden(scope);", '', V3('access')],
  ['pg-limits', P, 'if (count >= this.limits[resource]) throw limitReached(resource);', '', V3('access')],
  ['pg-poison-job', 'src/postgres-queue.js', 'AND attempts>=$1 FOR UPDATE SKIP LOCKED', 'AND attempts>$1 FOR UPDATE SKIP LOCKED', V3('gaps')],
  ['pg-plaintext-inbound-send', P, 'message.subject, this.vault.seal(message.text), this.vault.seal(message.html), message.idempotencyKey', 'message.subject, message.text, message.html, message.idempotencyKey', V3('access')],
  ['dsn-quadratic-content-type', 'src/dsn.js', "if (!isReport) return null;", "if (!/^Content-Type:[^\\r\\n]*multipart\\/report[^\\r\\n]*report-type=delivery-status/im.test(unfolded)) return null;", V3('fuzz')],
  ['capture-not-delivered', I, 'this.#deliverToLocalMailboxes(job, current);', '', V3('capture')],
  ['pg-capture-not-delivered', P, "if (status === 'captured_local') await this.#deliverToLocalMailboxes(client, { tenantId, projectId }, updated.rows[0]);", '', V3('capture')],
  ['webhook-replay-accepted', 'src/webhook.js', 'Math.abs(now / 1000 - Number(timestamp)) > toleranceSeconds', 'false', V3('gaps')],
  ['pg-dsn-ignored', P, "if (!session.envelope.mailFrom?.address) await this.#applyDsn(client, parseDeliveryStatusReport(rawMime.toString('utf8')), mailbox.tenantId, mailbox.projectId);", '', V3('gaps')],
  ['pg-dsn-unauthenticated', P, 'if (!report || !matchesReference(await this.#dsnKey(), report)) return;', 'if (!report) return;', V3('gaps')],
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
const clean = spawnSync(process.execPath, ['--test', '--test-concurrency=1', 'audit/v3/tests/*.audit.mjs'], { encoding: 'utf8', timeout: 600_000, maxBuffer: 1 << 26 });
console.log(`restored tree: exit=${clean.status} ${(clean.stdout.match(/^# (pass|fail) \d+/gm) ?? []).join(' ')}`);
console.log(`survivors: ${survived}`);
