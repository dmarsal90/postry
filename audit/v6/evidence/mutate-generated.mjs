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
// And this one since keys can be limited to source addresses.
source = patch(source, "if (request.method !== 'GET' && url.pathname.startsWith('/api/v1/') && !await authorize(apiKey))",
  "if (!signingIn && (route || request.method !== 'GET') && url.pathname.startsWith('/api/v1/') && !await authorize(apiKey, ip))");
// The facades were split by responsibility: find the one module that now holds the mutated code.
// In those modules the facade is the `store` argument and private methods are functions.
const moved = (text) => text.replace(/this\.#require\(/g, 'requireOwner(store, ').replace(/this\.#(\w+)\(\)/g, '$1(store)').replace(/this\.#(\w+)\(/g, '$1(store, ').replace(/\bthis\b/g, 'store');
source = `const moved = ${moved};\n${source}`;
source = patch(source, "const original = readFileSync(file, 'utf8');", "if (/src\\/(index|postgres-store)\\.js/.test(file)) { find = moved(find); replace = moved(replace); file = locate(file, find); }\n  const original = readFileSync(file, 'utf8');");
source = patch(source, 'for (const [id, file, find, replace, tests] of M) {', String.raw`const locate = (file, find) => {
  const pattern = new RegExp(find.match(/\w+|[^\w\s]/g).map((token) => token.replace(/[.*+?^$()|[\]{}\\]/g, '\\$&')).join('\\s*'));
  const folder = file.includes('postgres') ? 'src/postgres' : 'src/sqlite';
  return [file, ...readdirSync(folder).filter((name) => name.endsWith('.js')).map((name) => folder + '/' + name)].find((path) => pattern.test(readFileSync(path, 'utf8'))) ?? file;
};
for (let [id, file, find, replace, tests] of M) {`);
source = `import { readdirSync } from 'node:fs';\n${source}`;
const script = join(mkdtempSync(join(tmpdir(), 'postry-mutate-')), 'mutate.mjs');
writeFileSync(script, source);
process.exit(spawnSync(process.execPath, [script, ...process.argv.slice(2)], { stdio: 'inherit' }).status ?? 1);
