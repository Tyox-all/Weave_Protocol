// @weave_protocol/yoxallismus 0.3: PQ-hybrid signatures (Ed25519 + ML-DSA-65).
process.env.YOXALL_SILENCE_BETA_WARNING = '1';
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
const Y = await import('../dist/index.js');
const { signWith, verifyKeyBytes } = await import('../dist/sig.js');

const te = new TextEncoder();
const hex = (u) => Buffer.from(u).toString('hex');
const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const fill = (n, b) => new Uint8Array(n).fill(b);
const sha = (u) => createHash('sha256').update(u).digest('hex');
const vectors = JSON.parse(readFileSync(new URL('./vectors/yoxall-2-sig.json', import.meta.url), 'utf8'));
const flip = (u, i = 0) => { const c = new Uint8Array(u); c[i] ^= 1; return c; };
const edPub = (raw) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(raw)]), format: 'der', type: 'spki' });

// The exact bytes each half signs, rebuilt from the spec in src/sig.ts
const spec = (key, ctx, msg) => {
  const c = te.encode(ctx);
  return Buffer.concat([te.encode('weave-yoxall/2 hybrid-sig'), Buffer.from([0, c.length]), c, createHash('sha256').update(verifyKeyBytes(key)).digest(), msg]);
};

const key = Y.generateSigningKey();
const pub = Y.verifyKeyOf(key);
const msg = te.encode('agent intent: summarise the Q4 report');

describe('known answers', () => {
  test('Ed25519 key from seed matches RFC 8032 test vector 1', () => {
    const k = Y.signingKeyFromSeeds(fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'), fill(32, 1));
    assert.equal(hex(k.ed25519PublicKey), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
  });

  test('the committed yoxall-sig vector (locks the format)', () => {
    const v = vectors;
    const k = Y.signingKeyFromSeeds(fromHex(v.inputs.ed25519Seed), fromHex(v.inputs.mldsaSeed));
    assert.equal(hex(k.ed25519PublicKey), v.ed25519PublicKey);
    assert.equal(sha(k.mldsaPublicKey), v.mldsaPublicKeySha256);
    assert.equal(Y.keyIdOf(k), v.keyId);
    const s = signWith(k, te.encode(v.inputs.message), v.inputs.context, fromHex(v.inputs.mldsaRandomness));
    assert.equal(hex(s.ed25519), v.ed25519Signature);
    assert.equal(sha(s.mldsa), v.mldsaSignatureSha256);
    assert.ok(Y.verify(k, te.encode(v.inputs.message), s, v.inputs.context));
  });

  test('each half signs exactly the documented bytes', () => {
    const s = Y.sign(key, msg, 'spec');
    const m = spec(pub, 'spec', msg);
    assert.ok(edVerify(null, m, edPub(pub.ed25519PublicKey), s.ed25519));
    assert.ok(ml_dsa65.verify(s.mldsa, m, pub.mldsaPublicKey, { context: te.encode('weave-yoxall/2') }));
  });
});

describe('verify', () => {
  const s = Y.sign(key, msg, 'intent-capsule');

  test('accepts a good signature, with sizes as documented', () => {
    assert.ok(Y.verify(pub, msg, s, 'intent-capsule'));
    assert.equal(s.ed25519.length, 64);
    assert.equal(s.mldsa.length, 3309);
    assert.equal(verifyKeyBytes(pub).length, 1984);
  });

  test('rejects another message, context or key', () => {
    assert.ok(!Y.verify(pub, te.encode('agent intent: delete the repo'), s, 'intent-capsule'));
    assert.ok(!Y.verify(pub, msg, s, 'ward-receipt'));
    assert.ok(!Y.verify(pub, msg, { ...s, context: 'ward-receipt' }, 'ward-receipt'), 'relabelling the context is caught');
    assert.ok(!Y.verify(Y.verifyKeyOf(Y.generateSigningKey()), msg, s, 'intent-capsule'));
  });

  test('a tampered half fails, whichever half it is', () => {
    assert.ok(!Y.verify(pub, msg, { ...s, ed25519: flip(s.ed25519) }, 'intent-capsule'));
    assert.ok(!Y.verify(pub, msg, { ...s, mldsa: flip(s.mldsa, 100) }, 'intent-capsule'));
  });

  test('both halves are required: a good half paired with another signature\'s half fails', () => {
    const other = Y.sign(key, te.encode('something else'), 'intent-capsule');
    assert.ok(!Y.verify(pub, msg, { ...s, mldsa: other.mldsa }, 'intent-capsule'));
    assert.ok(!Y.verify(pub, msg, { ...s, ed25519: other.ed25519 }, 'intent-capsule'));
  });

  test('neither half is a valid plain signature over the message (no stripping)', () => {
    assert.ok(!edVerify(null, msg, edPub(pub.ed25519PublicKey), s.ed25519));
    assert.ok(!ml_dsa65.verify(s.mldsa, msg, pub.mldsaPublicKey));
    assert.ok(!ml_dsa65.verify(s.mldsa, msg, pub.mldsaPublicKey, { context: te.encode('weave-yoxall/2') }));
  });

  test('halves are bound to the whole hybrid key: sharing one half with another key pair is not enough', () => {
    const twin = Y.signingKeyFromSeeds(key.ed25519Seed, fill(32, 9)); // same Ed25519 key, different ML-DSA key
    const t = Y.sign(twin, msg, 'intent-capsule');
    assert.ok(!Y.verify(pub, msg, { ...s, ed25519: t.ed25519 }, 'intent-capsule'));
  });

  test('malformed input returns false, never throws', () => {
    assert.equal(Y.verify(pub, msg, { ...s, mldsa: s.mldsa.slice(1) }, 'intent-capsule'), false);
    assert.equal(Y.verify(pub, msg, { ...s, ed25519: new Uint8Array(0) }, 'intent-capsule'), false);
    assert.equal(Y.verify({ ...pub, mldsaPublicKey: new Uint8Array(5) }, msg, s, 'intent-capsule'), false);
    assert.equal(Y.verify(pub, msg, s, ''), false);
  });
});

describe('signing', () => {
  test('ML-DSA is hedged: two signatures differ, both verify', () => {
    const a = Y.sign(key, msg, 'x'), b = Y.sign(key, msg, 'x');
    assert.notEqual(hex(a.mldsa), hex(b.mldsa));
    assert.equal(hex(a.ed25519), hex(b.ed25519), 'Ed25519 is deterministic');
    assert.ok(Y.verify(pub, msg, a, 'x') && Y.verify(pub, msg, b, 'x'));
  });

  test('context must be 1–255 bytes', () => {
    assert.throws(() => Y.sign(key, msg, ''), /1–255/);
    assert.throws(() => Y.sign(key, msg, 'x'.repeat(256)), /1–255/);
    assert.ok(Y.verify(pub, msg, Y.sign(key, msg, 'x'.repeat(255)), 'x'.repeat(255)));
  });

  test('a key rebuilt from its seeds is the same key', () => {
    const again = Y.signingKeyFromSeeds(key.ed25519Seed, key.mldsaSeed);
    assert.equal(Y.keyIdOf(again), Y.keyIdOf(key));
    assert.ok(Y.verify(pub, msg, Y.sign(again, msg, 'x'), 'x'));
  });
});

describe('wire format (yoxall/2 envelopes)', () => {
  test('keys and signatures round-trip', () => {
    const s = Y.sign(key, msg, 'ward-receipt');
    const pub2 = Y.deserializeVerifyKey(Y.serializeVerifyKey(pub));
    const key2 = Y.deserializeSigningKey(Y.serializeSigningKey(key));
    const s2 = Y.deserializeSignature(Y.serializeSignature(s, pub));
    assert.equal(s2.keyId, Y.keyIdOf(pub));
    assert.ok(Y.verify(pub2, msg, s2, 'ward-receipt'));
    assert.ok(Y.verify(pub2, msg, Y.sign(key2, msg, 'ward-receipt'), 'ward-receipt'));
  });

  test('the public envelope holds no secret', () => {
    const j = JSON.parse(Y.serializeVerifyKey(key));
    assert.deepEqual(Object.keys(j).sort(), ['_type', '_version', 'alg', 'ed25519', 'keyId', 'mldsa']);
  });

  test('a keyId that does not match is refused', () => {
    const j = JSON.parse(Y.serializeVerifyKey(pub)); j.keyId = '0000000000000000';
    assert.throws(() => Y.deserializeVerifyKey(JSON.stringify(j)), /keyId/);
    const k = JSON.parse(Y.serializeSigningKey(key)); k.keyId = '0000000000000000';
    assert.throws(() => Y.deserializeSigningKey(JSON.stringify(k)), /keyId/);
  });

  test('wrong lengths, types and algorithms are refused', () => {
    const j = JSON.parse(Y.serializeSignature(Y.sign(key, msg, 'x'), pub));
    assert.throws(() => Y.deserializeSignature(JSON.stringify({ ...j, mldsa: j.mldsa.slice(4) })), /3309/);
    assert.throws(() => Y.deserializeSignature(JSON.stringify({ ...j, alg: 'ed25519' })), /algorithm/);
    assert.throws(() => Y.deserializeVerifyKey(JSON.stringify({ ...j, _type: 'yoxall-sig-pub' })), /ed25519|algorithm|bytes/);
  });
});
