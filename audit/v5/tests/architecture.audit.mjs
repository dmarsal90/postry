// V5: structural gates for POSTRY-039, POSTRY-042 and POSTRY-043.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

const read = (path) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
const imports = (name) => [...read(`src/${name}`).matchAll(/from '([^']+)'/g)].map((match) => match[1]);

test('domain modules depend on no storage, network or protocol adapter', () => {
  const adapters = /^(node:(sqlite|http|tls|fs|dns)|pg$|smtp-server$|mailparser$)|(postgres|sqlite|http-api|inbound-smtp|smtp-transport)/;
  for (const name of ['rules.js', 'access.js', 'domain-verification.js', 'vault.js']) {
    assert.deepEqual(imports(name).filter((value) => adapters.test(value)), [], name);
  }
});

test('HTTP and SMTP servers exist in exactly one adapter each', () => {
  const sources = readdirSync(new URL('../../../src/', import.meta.url)).filter((name) => name.endsWith('.js'));
  assert.deepEqual(sources.filter((name) => /createServer\b/.test(read(`src/${name}`))), ['http-api.js']);
  assert.deepEqual(sources.filter((name) => imports(name).includes('smtp-server')), ['inbound-smtp.js']);
});

test('Nodemailer is never imported by shipped code nor declared as a direct dependency', () => {
  const manifest = JSON.parse(read('package.json'));
  assert.equal(manifest.dependencies.nodemailer, undefined);
  for (const directory of ['src', 'bin', 'examples', 'dashboard', 'scripts']) {
    for (const name of readdirSync(new URL(`../../../${directory}/`, import.meta.url)).filter((entry) => /\.m?js$/.test(entry))) {
      assert.doesNotMatch(read(`${directory}/${name}`), /from 'nodemailer|require\('nodemailer|import\('nodemailer/, name);
    }
  }
});

test('both READMEs declare every unsupported function found by the first audit', () => {
  for (const file of ['README.md', 'README.es.md']) {
    const text = read(file);
    for (const feature of [/Gmail/, /Microsoft Graph/, /IMAP/, /OAuth/, /ARC\b/, /submission/i, /suppress|supresión/i, /spam/i, /Redis/, /S3/, /attachments|adjuntos/i]) {
      assert.match(text, feature, `${file}: ${feature}`);
    }
  }
});

test('public type declarations list exactly the methods that exist', async () => {
  for (const [module, name] of [['index', 'Postry'], ['postgres-store', 'PostgresStore'], ['client', 'PostryClient'], ['postgres-queue', 'PostgresQueue'], ['s3-object-store', 'S3ObjectStore']]) {
    const actual = Object.getOwnPropertyNames((await import(`../../../src/${module}.js`))[name].prototype).filter((item) => item !== 'constructor').sort();
    const body = read(`types/${module}.d.ts`).split(`export declare class ${name} {`)[1].split('\n}')[0];
    const declared = [...body.matchAll(/^ {2}(?!static |constructor)(\w+)\(/gm)].map((match) => match[1]).sort();
    assert.deepEqual(declared, actual, name);
  }
});

test('every package export ships a type declaration', () => {
  const manifest = JSON.parse(read('package.json'));
  for (const [name, target] of Object.entries(manifest.exports)) {
    assert.ok(read(target.types.slice(2)).length, name);
    assert.ok(read(target.default.slice(2)).length, name);
  }
  assert.ok(manifest.files.includes('types/'));
});

test('the pnpm lockfile matches the declared dependencies', () => {
  const manifest = JSON.parse(read('package.json'));
  const lock = read('pnpm-lock.yaml').split('\npackages:')[0];
  for (const [name, version] of Object.entries({ ...manifest.dependencies, ...manifest.devDependencies })) {
    assert.match(lock, new RegExp(`'?${name.replace(/[/@]/g, '\\$&')}'?:\\n\\s+specifier: ${version.replaceAll('.', '\\.')}\\n`), `${name}@${version}`);
  }
});

test('npm test runs only the test files, not the type fixtures beside them', async () => {
  const { scripts } = JSON.parse(read('package.json'));
  // Unquoted: cmd.exe would hand single quotes to Node, which then finds no files and reports success.
  assert.equal(scripts.test, 'node --test test/*.test.js');
});
