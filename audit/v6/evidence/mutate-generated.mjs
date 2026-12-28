// The V5 mutations stopped matching literally once tsc reformatted the generated JavaScript. This runs the same list
// (audit/v5/evidence/mutate.mjs, unchanged) matching its tokens with any spacing. Arguments: mutation ids. Run on a disposable copy.
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const patch = (source, find, replace) => {
  if (!source.includes(find)) throw new Error(`mutate.mjs changed: ${find}`);
  return source.replace(find, () => replace);
};
let source = readFileSync('audit/v5/evidence/mutate.mjs', 'utf8');
source = patch(source, 'const count = original.split(find).length - 1;',
  String.raw`const pattern = new RegExp(find.match(/\w+|[^\w\s]/g).map((token) => token.replace(/[.*+?^$()|[\]{}\\]/g, '\\$&')).join('\\s*'), 'g');
  const count = (original.match(pattern) ?? []).length;`);
source = patch(source, 'original.replace(find, () => replace)', 'original.replace(pattern, () => replace)');
// This one also changed its expression when the module was typed.
source = patch(source, "error.code === 'SPF_LOOKUP_LIMIT'", "errorCode(error) === 'SPF_LOOKUP_LIMIT'");
const script = join(mkdtempSync(join(tmpdir(), 'postry-mutate-')), 'mutate.mjs');
writeFileSync(script, source);
process.exit(spawnSync(process.execPath, [script, ...process.argv.slice(2)], { stdio: 'inherit' }).status ?? 1);
