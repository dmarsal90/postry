// The committed JavaScript of each migrated module is exactly what its TypeScript source compiles to.
import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));

test('src/*.js is up to date with src/*.ts', (t) => {
  const out = mkdtempSync(join(tmpdir(), 'postry-build-'));
  t.after(() => rmSync(out, { recursive: true, force: true }));
  execFileSync(process.execPath, [join(root, 'node_modules/typescript/bin/tsc'), '-p', 'tsconfig.build.json', '--outDir', out, '--rootDir', 'src'], { cwd: root });
  const sources = readdirSync(join(root, 'src'), { recursive: true }).filter((name) => name.endsWith('.ts') && !name.endsWith('.d.ts'));
  assert.ok(sources.length >= 7);
  for (const name of sources) {
    const built = name.replace(/\.ts$/, '.js');
    assert.equal(readFileSync(join(root, 'src', built), 'utf8'), readFileSync(join(out, built), 'utf8'), `${built} is stale: run npm run build`);
  }
});
