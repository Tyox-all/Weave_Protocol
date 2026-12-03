// @weave_protocol/yoxallismus 0.3: intent capsules.
process.env.YOXALL_SILENCE_BETA_WARNING = '1';
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const Y = await import('../dist/index.js');

const issuer = Y.generateSigningKey();
const trusted = [Y.verifyKeyOf(issuer)];
const t0 = new Date('2026-12-03T10:00:00Z');
const at = (min) => new Date(t0.getTime() + min * 60_000);
const scope = { capabilities: ['file_read', 'http_request'], read: ['/repo/docs/**'], urls: ['https://docs.example.com/**'] };
const issue = (extra = {}) => Y.issueIntent(issuer, { goal: 'Summarise the Q4 report', scope, ttlSeconds: 7200, now: t0, ...extra });
const check = (c, now = at(1), keys = trusted) => Y.verifyIntent(c, { trusted: keys, now });

describe('issue and verify', () => {
  test('a fresh capsule from a trusted issuer verifies', () => {
    const c = issue({ agent: 'claude-code' });
    const r = check(c);
    assert.ok(r.ok, r.reason);
    assert.match(c.id, /^[0-9a-f]{32}$/);
    assert.equal(c.expiresAt, at(120).toISOString());
    assert.deepEqual(c.scope, scope);
  });

  test('any change after issue breaks the signature', () => {
    const c = issue();
    for (const changed of [
      { ...c, goal: 'Delete the repository' },
      { ...c, scope: { ...scope, read: ['/**'] } },
      { ...c, scope: { ...scope, urls: [...scope.urls, 'https://evil.example/**'] } },
      { ...c, expiresAt: at(60 * 24 * 365).toISOString() },
      { ...c, agent: 'other-agent' },
      { ...c, id: 'f'.repeat(32) },
    ]) {
      const r = check(changed);
      assert.equal(r.ok, false);
      assert.match(r.reason, /invalid signature/);
    }
  });

  test('an untrusted issuer is refused, even with a valid signature', () => {
    const mallory = Y.generateSigningKey();
    const c = Y.issueIntent(mallory, { goal: 'Read everything', scope: { read: ['/**'] }, ttlSeconds: 60, now: t0 });
    const r = check(c);
    assert.equal(r.ok, false);
    assert.match(r.reason, /not trusted/);
  });

  test('swapping in an untrusted issuer key, keeping the trusted key\'s signature, fails', () => {
    const c = issue();
    const r = check({ ...c, issuer: Y.verifyKeyOf(Y.generateSigningKey()) });
    assert.equal(r.ok, false);
  });

  test('expired and not-yet-valid capsules are refused', () => {
    const c = issue();
    assert.match(check(c, at(120)).reason, /expired/);
    assert.ok(check(c, at(-4)).ok, 'small clock skew is tolerated');
    assert.match(check(c, at(-10)).reason, /not valid until/);
  });

  test('a signature over the same bytes for another purpose does not pass as a capsule signature', () => {
    const c = issue();
    const wire = JSON.parse(Y.serializeIntent(c));
    const { sig, ...unsigned } = wire;
    // Re-sign the exact body under a different context
    const canon = (v) => Array.isArray(v) ? `[${v.map(canon).join(',')}]` : v && typeof v === 'object' ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}` : JSON.stringify(v);
    const other = Y.sign(issuer, new TextEncoder().encode(canon(unsigned)), 'ward-receipt');
    const r = check({ ...c, sig: { ...other, context: 'intent-capsule' } });
    assert.equal(r.ok, false);
  });

  test('issuing refuses malformed scope', () => {
    assert.throws(() => Y.issueIntent(issuer, { goal: 'x', scope: { read: ['/a\n  - read: /**'] }, ttlSeconds: 60 }), /invalid scope.read/);
    assert.throws(() => Y.issueIntent(issuer, { goal: 'x', scope: { read: ['/a"'] }, ttlSeconds: 60 }), /invalid scope.read/);
    assert.throws(() => Y.issueIntent(issuer, { goal: 'x', scope: { exec: ['rm'] }, ttlSeconds: 60 }), /unknown scope field/);
    assert.throws(() => Y.issueIntent(issuer, { goal: '', scope: {}, ttlSeconds: 60 }), /goal/);
    assert.throws(() => Y.issueIntent(issuer, { goal: 'x', scope: {} }), /ttlSeconds or expiresAt/);
  });
});

describe('wire format (yoxall-intent)', () => {
  test('round-trips and still verifies', () => {
    const c = issue({ agent: 'claude-code' });
    const back = Y.deserializeIntent(Y.serializeIntent(c));
    assert.ok(check(back).ok);
    assert.equal(back.goal, c.goal);
    assert.equal(back.agent, 'claude-code');
  });

  test('editing the JSON file is caught', () => {
    const j = JSON.parse(Y.serializeIntent(issue()));
    j.scope.read.push('/home/**');
    assert.match(check(Y.deserializeIntent(JSON.stringify(j))).reason, /invalid signature/);
  });

  test('the envelope holds the issuer\'s public key only', () => {
    const j = JSON.parse(Y.serializeIntent(issue()));
    assert.equal(j._type, 'yoxall-intent');
    assert.equal(j.issuer._type, 'yoxall-sig-pub');
    assert.ok(!JSON.stringify(j).includes('Seed'));
  });

  test('a malformed file is reported, not thrown, by verify', () => {
    const c = issue();
    assert.match(check({ ...c, scope: null }).reason, /malformed/);
  });
});

test('loads synchronously with require(), as Ward needs', () => {
  const require = createRequire(import.meta.url);
  const R = require('../dist/index.js');
  assert.equal(typeof R.verifyIntent, 'function');
});
