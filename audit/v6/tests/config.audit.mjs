// M16: the embedded configuration is validated as a whole, before anything is written.
import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../../../src/index.js';
import { discard } from '../../../test/scratch.js';

const scratch = async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'postry-config-'));
  discard(root);
  return root;
};

test('the documented configuration is accepted', async (t) => {
  const dataDir = join(await scratch(t), 'data');
  const mail = await Postry.create({ mode: 'local', dataDir, database: { driver: 'sqlite' }, queue: { driver: 'sqlite', maxPendingJobs: 5 }, storage: { driver: 'local' } });
  assert.equal(mail.maxPendingJobs, 5);
  await mail.close();
});

test('bad configuration fails before anything is created', async (t) => {
  const root = await scratch(t);
  const dataDir = join(root, 'data');
  for (const [options, pattern] of [
    [{ mode: 'native' }, /Only local mode/],
    [{ database: { driver: 'postgres' } }, /PostgresStore/],
    [{ database: { url: 'x' } }, /unknown database option: url/],
    [{ queue: { driver: 'redis' } }, /queue\.driver/],
    [{ queue: { maxPendingJobs: 0 } }, /maxPendingJobs/],
    [{ storage: { driver: 's3' } }, /storage\.driver/],
    [{ storage: 'local' }, /storage must be an object/],
    [{ databaseFile: '' }, /databaseFile/],
    [{ smtp: {} }, /unknown Postry option: smtp/],
  ]) {
    await assert.rejects(Postry.create({ dataDir, ...options }), pattern);
    await assert.rejects(Postry.restore({ backupPath: join(root, 'none'), dataDir, ...options }), pattern);
    assert.equal(existsSync(dataDir), false);
  }
  await assert.rejects(Postry.create({ dataDir: 7 }), /dataDir/);
});
