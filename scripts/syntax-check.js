// `node --check` on every shipped script and product test, so that new files cannot be forgotten.
import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';

const root = new URL('../', import.meta.url);
for (const directory of ['bin', 'bench', 'dashboard', 'examples', 'scripts', 'src', 'test']) {
  for (const name of readdirSync(new URL(`${directory}/`, root))) {
    if (/\.m?js$/.test(name)) execFileSync(process.execPath, ['--check', new URL(`${directory}/${name}`, root).pathname], { stdio: 'inherit' });
  }
}
