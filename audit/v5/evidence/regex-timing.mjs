// Times every product regular expression flagged by security/detect-unsafe-regex on hostile input,
// at size n and 4n: a linear expression grows about 4x, a quadratic one about 16x.
import { performance } from 'node:perf_hooks';
import { readFileSync } from 'node:fs';
import { parseDeliveryStatusReport } from '../../../src/dsn.js';

const literal = (file, marker) => {
  const line = readFileSync(new URL(`../../../${file}`, import.meta.url), 'utf8').split('\n').find((item) => item.includes(marker));
  const source = line.slice(line.indexOf(marker));
  const end = source.search(/\/[dgimsuy]*(?=\.test\(|\)\)?[?;,.]| \? )/);
  return new RegExp(source.slice(1, end), source.slice(end + 1).match(/^[dgimsuy]*/)[0]);
};
const time = (work) => { const start = performance.now(); work(); return performance.now() - start; };
const report = (name, sizes, work) => {
  const [small, large] = sizes.map((n) => Math.min(...[1, 2, 3].map(() => time(() => work(n)))));
  console.log(JSON.stringify({ name, sizes, ms: [+small.toFixed(2), +large.toFixed(2)], growth: +(large / Math.max(small, 0.01)).toFixed(1) }));
};

const spfTerm = literal('src/domain-auth.js', '/^([+?~-]?)');
const mapped = literal('src/domain-auth.js', '/^::ffff:');
const dnsLabel = literal('src/domain-verification.js', '/^[a-z0-9](?:');
const licenseSection = literal('scripts/license-audit.js', '/^(?:#{1,6}');

report('spf term', [10_000, 40_000], (n) => { spfTerm.test(`a:${'b'.repeat(n)}/1//`); spfTerm.test(`${'a'.repeat(n)}!`); spfTerm.test(`a/${'1'.repeat(n)}x`); });
report('ipv4-mapped', [10_000, 40_000], (n) => mapped.test(`::ffff:${'1.'.repeat(n)}`));
report('dns label (callers cap at 63)', [63, 252], (n) => dnsLabel.test(`a${'-'.repeat(n)}!`));
report('license readme section', [2_000, 8_000], (n) => licenseSection.test(`license${'\n'.repeat(n)}`));
const head = 'Content-Type: multipart/report; report-type=delivery-status\r\n\r\n';
for (const [name, unit] of [['envelope id', 'Original-Envelope-Id:'], ['message id', 'Message-ID: <aaaaaaaa'], ['recipient', 'Final-Recipient: rfc822;'], ['action', 'Action:'], ['blank lines', 'Action: failed'.concat('\n'.repeat(50))], ['spaces', 'Status:'.concat(' '.repeat(200))]]) {
  report(`dsn ${name}`, [50_000, 200_000], (n) => parseDeliveryStatusReport(head + `${unit}\n`.repeat(Math.ceil(n / (unit.length + 1)))));
  report(`dsn ${name} long line`, [50_000, 200_000], (n) => parseDeliveryStatusReport(`${head}${unit}${' '.repeat(n)}!`));
}
