import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateSpf } from '../../../src/domain-auth.js';

const resolver = (record, extra = {}) => ({
  resolveTxt: async () => [[record]],
  resolve4: async () => ['192.0.2.10'],
  resolve6: async () => ['2001:db8::10'],
  resolveMx: async () => [{ exchange: 'mx.example.test', priority: 1 }],
  ...extra,
});
const spf = async (record, ip, extra) => (await evaluateSpf({ ip, mailFrom: 'a@example.test', resolver: resolver(record, extra) })).result;

test('SPF honours IPv6 prefix lengths (RFC 7208 5.6)', async () => {
  assert.equal(await spf('v=spf1 ip6:2001:db8::/32 -all', '2001:db8:1::5'), 'pass');
  assert.equal(await spf('v=spf1 ip6:2001:db8::/32 -all', '2001:db9::5'), 'fail');
  assert.equal(await spf('v=spf1 ip4:192.0.2.0/24 -all', '192.0.2.99'), 'pass');
});

test('SPF accepts the dual-cidr-length syntax of a and mx', async () => {
  for (const term of ['a', 'mx']) {
    assert.equal(await spf(`v=spf1 ${term}//64 -all`, '2001:db8::99'), 'pass');
    assert.equal(await spf(`v=spf1 ${term}/24//64 -all`, '192.0.2.99'), 'pass');
    assert.equal(await spf(`v=spf1 ${term}/24 -all`, '192.0.2.99'), 'pass');
    assert.equal(await spf(`v=spf1 ${term} -all`, '192.0.2.99'), 'fail');
  }
});

test('SPF reports permerror whichever mechanism exceeds the DNS lookup limit', async () => {
  assert.equal(await spf(`v=spf1 ${'a '.repeat(11)}-all`, '198.51.100.1'), 'permerror');
  assert.equal(await spf(`v=spf1 ${'mx '.repeat(6)}-all`, '198.51.100.1'), 'permerror');
});

test('provider adapter kinds inherited from Object.prototype are unsupported', async () => {
  const { assertProviderAdapter } = await import('../../../src/provider-adapters.js');
  for (const kind of ['constructor', 'toString', '__proto__']) {
    assert.throws(() => assertProviderAdapter(kind, {}), /unsupported provider adapter kind/);
  }
});
