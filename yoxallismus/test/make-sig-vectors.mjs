// Regenerates test/vectors/yoxall-2-sig.json. The committed vectors LOCK the
// yoxall-sig format: only rerun this for a deliberate, versioned change.
import { writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
process.env.YOXALL_SILENCE_BETA_WARNING = '1';
const { signingKeyFromSeeds, signWith, keyIdOf } = await import('../dist/sig.js');
const hex = (u) => Buffer.from(u).toString('hex');
const fill = (n, b) => new Uint8Array(n).fill(b);
const sha = (u) => createHash('sha256').update(u).digest('hex');

const key = signingKeyFromSeeds(fill(32, 0x61), fill(32, 0x62));
const message = new TextEncoder().encode('weave-yoxall/2 known-answer message');
const sig = signWith(key, message, 'kat', fill(32, 0x63));
const out = {
  description: 'Hybrid Ed25519 + ML-DSA-65 signature, deterministic inputs. Byte fields are hex; large fields as SHA-256.',
  inputs: { ed25519Seed: hex(fill(32, 0x61)), mldsaSeed: hex(fill(32, 0x62)), message: 'weave-yoxall/2 known-answer message', context: 'kat', mldsaRandomness: hex(fill(32, 0x63)) },
  ed25519PublicKey: hex(key.ed25519PublicKey),
  mldsaPublicKeySha256: sha(key.mldsaPublicKey),
  keyId: keyIdOf(key),
  ed25519Signature: hex(sig.ed25519),
  mldsaSignatureSha256: sha(sig.mldsa),
};
writeFileSync(new URL('./vectors/yoxall-2-sig.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.log('wrote test/vectors/yoxall-2-sig.json');
