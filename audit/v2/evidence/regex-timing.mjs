// The ten detect-unsafe-regex hits, plus the one regex ESLint did not flag (dkim canonicalBody).
const cases = [
  ['license-audit:47', /^(?:#{1,6}\s*)?(?:license|licence)(?:\s*\([^\n]*\))?\s*\n([\s\S]*)$/im, (n) => `license${' '.repeat(n)}`],
  ['domain-auth:50', /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i, (n) => `::ffff:${'1.'.repeat(n / 2)}`],
  ['domain-auth:70', /^([+?~-]?)([a-z0-9]+)(?::([^/]+))?(?:\/([0-9]+))?(?:\/([0-9]+))?$/i, (n) => `a:${'x'.repeat(n)}/`],
  ['domain-diagnostics:10/29, domain-verification:10', /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i, (n) => `${'a'.repeat(n)}!`],
  ['index:1047', /^\/api\/v1\/mailboxes\/([^/]+)\/threads(?:\?(.*))?$/, (n) => `/api/v1/mailboxes/${'a?'.repeat(n / 2)}`],
  ['index:1075', /^\/api\/v1\/mailboxes\/([^/]+)\/messages(?:\?(.*))?$/, (n) => `/api/v1/mailboxes/${'a?'.repeat(n / 2)}`],
  ['smtp-transport:88/154', /^\d+(?:\.\d+){3}$/, (n) => '1.'.repeat(n / 2)],
  ['NOT FLAGGED dkim:21 trailing-space', /[ \t]+$/g, (n) => `${' '.repeat(n)}x`],
];
for (const [name, regex, make] of cases) {
  const times = [10_000, 40_000].map((n) => { const s = make(n); const t = performance.now(); s.replace(regex, ''); return (performance.now() - t).toFixed(1); });
  console.log(name.padEnd(52), `10k=${times[0]}ms 40k=${times[1]}ms`);
}
