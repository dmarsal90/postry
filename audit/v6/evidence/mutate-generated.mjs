// The V5 mutations that no longer match because tsc reformats the generated JavaScript. Run on a disposable copy.
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';

const M = [
  ['delivery-uncertain-as-retry', 'src/delivery.js', /if \(error\.deliveryUncertain && transmitting\.includes\(recipient\)\) \{\s*uncertain\.push\(recipient\);\s*continue;\s*\}/, '', 'delivery'],
  ['delivery-status-ignores-uncertain', 'src/delivery.js', /if \(uncertain\)\s*return 'delivery_uncertain';/, '', 'delivery'],
  ['delivery-accepted-not-persisted', 'src/delivery.js', /await markAccepted\(recipient\);/, '', 'delivery'],
  ['dsn-quadratic-content-type', 'src/dsn.js', /if \(!isReport\)\s*return null;/, "if (!/^Content-Type:[^\\r\\n]*multipart\\/report[^\\r\\n]*report-type=delivery-status/im.test(unfolded)) return null;", 'fuzz'],
];
let survived = 0;
for (const [id, file, find, replace, suite] of M) {
  const original = readFileSync(file, 'utf8');
  if (!find.test(original)) { console.log(`NOT_APPLIED\t${id}`); survived += 1; continue; }
  writeFileSync(file, original.replace(find, () => replace));
  const run = spawnSync(process.execPath, ['--test', '--test-concurrency=1', '--test-timeout=40000', `audit/v3/tests/${suite}.audit.mjs`], { encoding: 'utf8', timeout: 150_000, maxBuffer: 1 << 26 });
  writeFileSync(file, original);
  if (run.status === 0) survived += 1;
  console.log(`${run.status === 0 ? 'SURVIVED' : 'KILLED'}\t${id}`);
}
console.log(`survivors: ${survived}`);
