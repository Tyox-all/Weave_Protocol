/**
 * PQ-hybrid signatures: Ed25519 + ML-DSA-65 (NIST FIPS 204).
 *
 * A hybrid signature is valid only if BOTH halves verify. Forging one needs
 * a break of Ed25519 AND of ML-DSA-65: if a quantum computer breaks
 * Ed25519 (Shor), ML-DSA still holds; if a flaw in ML-DSA appears, Ed25519
 * still holds. Long-lived evidence, such as audit receipts, signed policies
 * and intent capsules, needs this: a classical signature made today could be
 * forged once large quantum computers exist ("harvest now, forge later").
 *
 * WHAT EACH HALF SIGNS
 *   m' = "weave-yoxall/2 hybrid-sig" ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ SHA-256(pk) ‖ msg
 *     ctx: 1–255 bytes naming what is signed ("ward-receipt", "intent-capsule"…),
 *          so a signature made for one purpose can't be replayed for another.
 *     pk:  the hybrid public key, ed25519 ‖ ml-dsa-65 (1984 bytes), so neither
 *          half can be moved onto another key pair.
 *   Ed25519 signs m'. ML-DSA-65 signs m' with FIPS 204 context
 *   "weave-yoxall/2". Because both sign m', not msg, neither half taken out
 *   on its own is a valid plain Ed25519 or ML-DSA signature over msg
 *   (no stripping).
 *
 * SIGNING
 *   Ed25519 is deterministic (RFC 8032). ML-DSA is "hedged" (FIPS 204's
 *   default): fresh randomness mixed with the key, so a weak RNG doesn't
 *   leak the key, and repeated signatures differ.
 *
 * SIZES
 *   Public key: [Ed25519 32B][ML-DSA-65 1952B] = 1984 bytes
 *   Secret key: [Ed25519 seed 32B][ML-DSA-65 seed 32B] = 64 bytes (keys are
 *               re-derived from the seeds when signing)
 *   Signature:  [Ed25519 64B][ML-DSA-65 3309B] = 3373 bytes
 */

import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as edSign, verify as edVerify } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const SIG_ALG = 'ed25519+ml-dsa-65';
const PREFIX = new TextEncoder().encode('weave-yoxall/2 hybrid-sig');
const MLDSA_CONTEXT = new TextEncoder().encode('weave-yoxall/2');

export const ED25519_PUB = 32;
export const ED25519_SIG = 64;
export const MLDSA_PUB = 1952;
export const MLDSA_SIG = 3309;
export const SEED = 32;

export interface HybridVerifyKey {
  ed25519PublicKey: Uint8Array;
  mldsaPublicKey: Uint8Array;
}

export interface HybridSigningKey extends HybridVerifyKey {
  /** Secret: 32-byte Ed25519 seed */
  ed25519Seed: Uint8Array;
  /** Secret: 32-byte ML-DSA-65 seed (FIPS 204 ξ) */
  mldsaSeed: Uint8Array;
}

export interface HybridSignature {
  /** What was signed, as given to sign() */
  context: string;
  ed25519: Uint8Array;
  mldsa: Uint8Array;
}

// ─── Keys ───────────────────────────────────────────────────────

const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');

const edPrivate = (seed: Uint8Array) => createPrivateKey({ key: Buffer.concat([ED_PKCS8, Buffer.from(seed)]), format: 'der', type: 'pkcs8' });
const edPublic = (pub: Uint8Array) => createPublicKey({ key: Buffer.concat([ED_SPKI, Buffer.from(pub)]), format: 'der', type: 'spki' });

function edPublicFromSeed(seed: Uint8Array): Uint8Array {
  const der = createPublicKey(edPrivate(seed)).export({ type: 'spki', format: 'der' });
  return new Uint8Array(der.subarray(der.length - ED25519_PUB));
}

/** Generate a hybrid signing key from fresh randomness. */
export function generateSigningKey(): HybridSigningKey {
  return signingKeyFromSeeds(randomBytes(SEED), randomBytes(SEED));
}

/**
 * Rebuild a signing key from its two 32-byte seeds (also how test vectors
 * are made). The seeds are the whole secret: keep them as secret as the key.
 */
export function signingKeyFromSeeds(ed25519Seed: Uint8Array, mldsaSeed: Uint8Array): HybridSigningKey {
  if (ed25519Seed.length !== SEED || mldsaSeed.length !== SEED) throw new Error(`yoxall sig: seeds must be ${SEED} bytes each`);
  const ml = ml_dsa65.keygen(new Uint8Array(mldsaSeed));
  return {
    ed25519Seed: new Uint8Array(ed25519Seed),
    mldsaSeed: new Uint8Array(mldsaSeed),
    ed25519PublicKey: edPublicFromSeed(ed25519Seed),
    mldsaPublicKey: ml.publicKey,
  };
}

/** The public half, safe to share. */
export function verifyKeyOf(key: HybridSigningKey | HybridVerifyKey): HybridVerifyKey {
  return { ed25519PublicKey: new Uint8Array(key.ed25519PublicKey), mldsaPublicKey: new Uint8Array(key.mldsaPublicKey) };
}

/** Raw hybrid public key: ed25519 ‖ ml-dsa-65 (1984 bytes). */
export function verifyKeyBytes(key: HybridVerifyKey): Uint8Array {
  return concat(key.ed25519PublicKey, key.mldsaPublicKey);
}

/** First 16 hex characters of SHA-256 of the hybrid public key. */
export function keyIdOf(key: HybridVerifyKey): string {
  return createHash('sha256').update(verifyKeyBytes(key)).digest('hex').slice(0, 16);
}

// ─── Sign / verify ──────────────────────────────────────────────

function contextBytes(context: string): Uint8Array {
  const c = new TextEncoder().encode(context);
  if (c.length < 1 || c.length > 255) throw new Error('yoxall sig: context must be 1–255 bytes');
  return c;
}

/** m' = PREFIX ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ SHA-256(pk) ‖ msg */
function representative(key: HybridVerifyKey, ctx: Uint8Array, message: Uint8Array): Uint8Array {
  const pkHash = createHash('sha256').update(verifyKeyBytes(key)).digest();
  return concat(PREFIX, Uint8Array.of(0, ctx.length), ctx, pkHash, message);
}

/** Sign `message` for the purpose named by `context` (1–255 bytes, e.g. "ward-receipt"). */
export function sign(key: HybridSigningKey, message: Uint8Array, context: string): HybridSignature {
  return signWith(key, message, context, randomBytes(32));
}

/**
 * Sign with caller-supplied ML-DSA randomness. For known-answer test vectors
 * only: real signing goes through sign(). Not exported from the package index.
 */
export function signWith(key: HybridSigningKey, message: Uint8Array, context: string, mldsaRandomness: Uint8Array): HybridSignature {
  const ctx = contextBytes(context);
  const m = representative(key, ctx, message);
  const ed = new Uint8Array(edSign(null, m, edPrivate(key.ed25519Seed)));
  const { secretKey } = ml_dsa65.keygen(new Uint8Array(key.mldsaSeed));
  const ml = ml_dsa65.sign(m, secretKey, { context: MLDSA_CONTEXT, extraEntropy: new Uint8Array(mldsaRandomness) });
  secretKey.fill(0);
  return { context, ed25519: ed, mldsa: ml };
}

/**
 * True only if both halves verify for this key, message and context.
 * Never throws for a bad or malformed signature: it returns false.
 */
export function verify(key: HybridVerifyKey, message: Uint8Array, signature: HybridSignature, context: string): boolean {
  try {
    if (signature.context !== context) return false;
    if (key.ed25519PublicKey.length !== ED25519_PUB || key.mldsaPublicKey.length !== MLDSA_PUB) return false;
    if (signature.ed25519.length !== ED25519_SIG || signature.mldsa.length !== MLDSA_SIG) return false;
    const m = representative(key, contextBytes(context), message);
    // Evaluate both, so the time taken doesn't reveal which half failed
    const edOk = edVerify(null, m, edPublic(key.ed25519PublicKey), signature.ed25519);
    const mlOk = ml_dsa65.verify(signature.mldsa, m, key.mldsaPublicKey, { context: MLDSA_CONTEXT });
    return edOk && mlOk;
  } catch {
    return false;
  }
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
