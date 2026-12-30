// Needs the audited base commit unpacked next to the tree as ./base (git archive 334964d).
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Postry } from '../../../src/index.js';
import { Postry as Old } from '../../../base/src/index.js';
import { account, resolverFor } from './helpers.mjs';
import { discard } from '../../../test/scratch.js';

async function legacy(t, seed) {
  const dataDir = await mkdtemp(join(tmpdir(), 'postry-up-'));
  discard(dataDir);
  const old = await Old.create({ dataDir });
  const data = seed(old);
  await old.close();
  return { dataDir, ...data };
}

test('control: a database from 334964d opens, keeps data and still drains its queue', async (t) => {
  const { dataDir, key, id } = await legacy(t, (old) => {
    const a = account(old, 'a');
    old.createMailbox({ apiKey: a.key.secret, address: 'in@a.test' });
    return { key: a.key, id: old.send({ apiKey: a.key.secret, from: 'x@a.test', to: ['r@b.test'], subject: 's', text: 't' }).id };
  });
  const mail = await Postry.create({ dataDir, domainResolver: resolverFor(new Map()) });
  assert.equal(mail.processNext().id, id);
  assert.equal(mail.listMailboxes({ apiKey: key.secret }).length, 1);
  await mail.close();
});

test('V2-014 a database already hit by POSTRY-004 can still be upgraded', async (t) => {
  const { dataDir } = await legacy(t, (old) => {
    const a = account(old, 'a');
    const b = account(old, 'b');
    const box = old.createMailbox({ apiKey: a.key.secret, address: 'in@a.test' });
    old.createAlias({ apiKey: a.key.secret, mailboxId: box.id, address: 'sales@a.test' });
    old.createMailbox({ apiKey: b.key.secret, address: 'sales@a.test' });
    return {};
  });
  await assert.doesNotReject(async () => { const mail = await Postry.create({ dataDir }); await mail.close(); });
});
