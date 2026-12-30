// Fails CI instead of letting PostgreSQL or STARTTLS coverage be skipped silently.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

test('CI provides everything the optional tests need', { skip: process.env.CI && process.platform !== 'win32' ? false : 'only enforced in the Linux CI jobs' }, () => {
  assert.ok(process.env.POSTRY_TEST_POSTGRES_URL, 'POSTRY_TEST_POSTGRES_URL is required in CI');
  assert.equal(spawnSync('openssl', ['version'], { stdio: 'ignore' }).status, 0, 'openssl is required in CI');
});
