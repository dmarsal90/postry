// Dependency rules of the module layout (docs/adr/0003). Type-only imports are erased from the generated JavaScript.
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { Postry } from '../../../src/index.js';
import { PostgresStore } from '../../../src/postgres-store.js';

const src = resolve(dirname(fileURLToPath(import.meta.url)), '../../../src');
const graph = new Map(readdirSync(src, { recursive: true }).filter((file) => file.endsWith('.js')).map((file) => [file,
  [...readFileSync(join(src, file), 'utf8').matchAll(/(?:^|\n)(?:import|export)[^;\n]*?from '(\.[^']+)'/g)].map(([, target]) => join(dirname(file), target))]));
const layer = (file) => file.split('/').length > 1 ? file.split('/')[0] : null;

test('there are no import cycles', () => {
  const done = new Set();
  const visit = (file, stack) => {
    assert.ok(!stack.includes(file), `cycle: ${[...stack, file].join(' > ')}`);
    if (done.has(file)) return;
    for (const next of graph.get(file) ?? []) visit(next, [...stack, file]);
    done.add(file);
  };
  for (const file of graph.keys()) visit(file, []);
});

test('storage modules never reach the other backend, and only its facade reaches them', () => {
  const facades = { sqlite: 'index.js', postgres: 'postgres-store.js' };
  for (const [file, targets] of graph) {
    for (const target of targets) {
      if (layer(target)) assert.ok(file === facades[layer(target)] || layer(file) === layer(target), `${file} imports ${target}`);
      if (layer(file)) assert.ok(!Object.values(facades).includes(target), `${file} imports a facade`);
    }
  }
});

test('a misspelt option is rejected instead of ignored', async () => {
  await assert.rejects(Postry.create({ encription: {} }), /unknown Postry option: encription/);
  await assert.rejects(Postry.create({ queue: { maxPending: 1 } }), /unknown queue option: maxPending/);
  assert.throws(() => new PostgresStore({ connectionString: 'postgres://x@127.0.0.1/x', webhok: null }), /unknown PostgresStore option: webhok/);
});
