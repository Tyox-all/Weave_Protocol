# Threat Model — @weave_protocol/yoxallismus v0.3.0-beta.0

**Status:** EXPERIMENTAL. NOT AUDITED. Beta software.

**Purpose:** This document names every known attack class this library defends against, every one it does not, every assumption it makes about the runtime environment, and every known limitation of the current release. Read this before adopting.

This is the document a serious developer reads before choosing to depend on a cryptographic library. It is also the document that protects users when a vulnerability is discovered — you can point to what was and wasn't in scope.

---

## Adversary model

We assume the following adversary capabilities:

| Adversary tier | Capabilities | In scope? |
|---|---|---|
| **Passive network observer** | Reads all ciphertexts in transit | ✅ Yes |
| **Active network attacker** | Reads, modifies, replays, injects ciphertexts | ✅ Yes |
| **Malicious sender** | Sends crafted ciphertexts to try to break decryption | ✅ Yes |
| **Compromised session key holder** | Has one specific message key at time T | ✅ Yes (partial — forward secrecy) |
| **Compromised long-term key holder** | Has recipient's full private keypair | ❌ Out of scope for confidentiality (any KEM fails here) |
| **Quantum-computing adversary (harvest-now-decrypt-later)** | Records ciphertexts now, decrypts post-quantum-computer | ✅ Yes (via hybrid KEM PQ half) |
| **Nation-state with unbounded resources** | Timing, cache, power, EM side channels | ❌ Out of scope |
| **Endpoint attacker with code execution** | Reads memory, dumps process | ❌ Out of scope |
| **Supply chain attacker** | Compromises upstream dependency | ⚠️ Partial (see § Supply Chain) |
| **RNG compromise** | Predictable/controlled randomness from Node crypto | ❌ Out of scope (defer to Node) |

---

## What v0.1 defends against

### C1. Confidentiality against passive observers
**Primitive:** AES-256-GCM AEAD wrapped around every message
**Assumption:** AES-256 remains classically and quantum-resistant to Grover attacks (128-bit effective quantum strength — acceptable for beta scope)

### C2. Integrity against active tampering
**Primitive:** GCM 128-bit authentication tag on every ciphertext
**Verified:** `weave-yoxall audit-self` runs single-bit ciphertext flip, tag flip, wrong-key attacks; all rejected

### C3. Context binding via Associated Data
**Primitive:** AAD field bound into every AEAD encryption
**Use:** Prevents an attacker from replaying ciphertext across contexts (e.g. session A message swapped into session B)

### C4. Post-quantum shared-secret exchange
**Primitive:** ML-KEM-768 (NIST FIPS 203) composed with X25519 via HKDF-SHA-256
**Guarantee:** An attacker must break BOTH X25519 (via Shor) AND ML-KEM (via a novel lattice attack) to recover the shared secret
**Reference:** Signal PQXDH, Cloudflare X25519Kyber768Draft00, Google Chrome KyberHybrid

### C5. Harvest-now-decrypt-later resistance
**Assumption:** Recorded ciphertexts, decrypted after a fault-tolerant quantum computer arrives, remain confidential because the PQ half is not broken by Shor
**Caveat:** This assumes ML-KEM-768 remains secure. NIST's confidence is high but not absolute; SPHINCS+ or HQC as backup is a possible v0.2 addition

### C6. Wrong-recipient rejection
**Primitive:** ML-KEM's implicit rejection + X25519 correctness
**Behavior:** A wrong recipient trying to decapsulate produces a *different* shared secret; subsequent AEAD decryption fails with authentication error

### C7. Forward secrecy within a session
**Primitive:** Double Ratchet symmetric chains (HMAC-SHA-256); message keys deleted after use
**Guarantee:** Compromising session state at message N does not reveal earlier messages

### C8. Chosen-ciphertext security (IND-CCA2)
**Primitive:** ML-KEM-768 provides IND-CCA2 by construction; X25519 is used with ephemeral keys per encapsulation
**Behavior:** An attacker cannot use the recipient as a decryption oracle to extract information about other ciphertexts

### C9. Post-compromise security (new in v0.2)
**Primitive:** Double Ratchet DH ratchet (fresh X25519 keys every round trip)
**Guarantee:** An attacker who copies a party's full session state can read traffic only until both parties have sent again. After that round trip the session derives keys from DH secrets the attacker never saw. The test suite demonstrates this with a stolen session copy.
**Limitation:** Healing requires the attacker to be passive during the round trip. An active attacker holding the state can impersonate the party instead.

### C10. Out-of-order and lost messages (new in v0.2)
**Primitive:** Skipped-message key retention (at most 1000 per chain step, 2000 in total)
**Guarantee:** Messages can arrive in any order and some can be lost; the session stays in sync. A lost first message doesn't strand the session, because the handshake is repeated until the first reply.

### C11. Robust decryption (new in v0.2)
**Behavior:** Forged, replayed, or out-of-window ratchet messages throw and leave the session unchanged, because decryption runs on a copy that is committed only after authentication succeeds.

### C12. Single-primitive break of the symmetric cipher (optional, new in v0.2)
**Primitive:** Cascade mode, with AES-256-GCM inside ChaCha20-Poly1305 under independent HKDF-derived keys
**Guarantee:** Confidentiality holds if either AES-256 or ChaCha20 holds.

### C13. Post-quantum signatures (new in v0.3)
**Primitive:** Ed25519 + ML-DSA-65 (NIST FIPS 204); both halves must verify
**Guarantee:** A signature can't be forged unless both Ed25519 and ML-DSA-65 are broken, so signatures made today stay trustworthy after large quantum computers arrive ("harvest now, forge later"). Each half signs a domain-separated encoding that binds the purpose (context) and the whole hybrid public key. A signature made for one purpose doesn't verify for another, a half can't be moved to another key pair, and neither half is a valid plain Ed25519 or ML-DSA signature on its own.
**Limits:** It proves who signed, not that the signer was honest. There is no key revocation or rotation: decide at a higher layer which keys you trust.

### C14. Intent tampering and drift (new in v0.3)
**Primitive:** Intent capsules: the task's goal and scope, signed with C13 under context `intent-capsule` by a key the agent never holds
**Guarantee:** An agent, or a prompt injection steering it, can't widen, extend or rewrite its own intent: any change to the goal, scope, expiry or target agent breaks the signature, and a capsule from an untrusted key is refused even when its signature is valid. A policy engine that checks every tool call against a verified capsule (Ward does) can detect and block drift.
**Limits:** The capsule says what is allowed, not that the agent's work matches the goal: a call inside the scope can still do the wrong thing. It can only be as narrow as the scope you write. Anyone who can delete the capsule file can stop it applying, so a policy that requires one must fail closed when it is missing, as Ward's does.


---

## What v0.2 does NOT defend against

### N1. Post-quantum post-compromise security
**Missing:** A PQ KEM inside the ratchet (as in Signal's SPQR / triple ratchet)
**Impact:** The session start is hybrid post-quantum, but ongoing DH ratchet steps are classical X25519. A future quantum attacker who recorded the traffic and later breaks X25519 can follow the ratchet *after* the first DH step. Messages protected only by the initial KEM chain remain PQ-safe.
**Planned:** after v0.3

### N2. Multi-agent m-of-n threshold decryption
**Missing:** Threshold encryption primitive
**Impact:** Any single compromised agent that holds a private key can decrypt state that was intended to require multi-party approval
**Planned:** v0.3

### N3. Sender authentication
**Missing:** Identity keys or signatures
**Impact:** Sealed boxes and ratchet sessions are **sender-anonymous**: the recipient learns that someone who knew its public key sent the message, not who.
**Partly addressed in v0.3:** hybrid signatures (C13) let a sender sign what they seal, but sealed boxes and ratchet messages are not signed automatically yet. Sign the plaintext with `sign()`, or authenticate peers at a higher layer (for example Domere handoff tokens).

### N4. Side-channel attacks
**Missing:** Constant-time guarantees, memory-cleared secret handling, side-channel resistant primitives
**Impact:** An attacker with timing, cache, power, or EM measurement access may be able to recover keys
**Assumption:** Attackers with side-channel access have already compromised the endpoint

### N5. Compromised randomness
**Missing:** RNG verification, hardware RNG integration (QRNG)
**Impact:** If Node's `crypto.randomBytes()` returns predictable output (compromised RNG, buggy CPU, VM entropy starvation), all key generation and nonce generation is compromised
**Planned:** QRNG hook in v0.3

### N6. Malicious dependency updates
**Missing:** No lockfile verification, no reproducible builds, no dependency signing
**Impact:** A compromised `@noble/post-quantum` update could substitute broken cryptography without detection
**Mitigation:** We use `@noble/post-quantum` from Paul Miller's well-audited noble suite; the risk is low but not zero
**Planned:** SLSA/reproducible-build attestations in v0.3+

### N7. Endpoint compromise
**Missing:** Memory scrubbing after key use, TEE integration, hardware-backed key storage
**Impact:** An attacker with code execution on the endpoint can read all cryptographic material from process memory
**Assumption:** Endpoint security is out of scope for a cryptographic library

### N8. Regulated data handling
**Missing:** No FIPS 140-3 validation, no HIPAA-compliant audit trail, no PCI-DSS-approved deployment model
**Impact:** Cannot be used for regulated data storage or transmission
**Explicit non-goal for the beta series**

### N9. Formal audit
**Missing:** No external cryptographic audit by Trail of Bits, NCC Group, Cure53, or comparable
**Impact:** Any latent implementation bug is undiscovered
**By design for the beta series** — validation is via public use, forks, and responsible disclosure (see SECURITY.md)

---

## Assumptions about the runtime environment

- **Node.js ≥ 18** with functional `crypto` module (AES-256-GCM, HKDF, X25519 keygen, DER SPKI/PKCS8 encoding)
- **`@noble/post-quantum` ≥ 0.4.0** installed and unmodified
- **RNG** functioning correctly (`crypto.randomBytes()` returns cryptographically-random output)
- **Endpoint** not compromised
- **Filesystem** protects the `.priv` file with mode 600 (or equivalent)
- **Wire format** endpoints agree on `_version` field and reject unknown versions

---

## Supply chain

### Dependencies (v0.1.0-beta.0)

| Package | Version | Purpose | Risk |
|---|---|---|---|
| `@noble/post-quantum` | ^0.4.0 | ML-KEM-768 primitive | LOW — Paul Miller's audited noble suite |
| Node built-in `crypto` | ≥ 18 | X25519, AES-256-GCM, HKDF | LOW — audited by Node maintainers |

No native modules. No transitive deps beyond the standard toolchain. `npm audit` should report 0 vulnerabilities.

### Build reproducibility

- Deterministic TypeScript compilation from published source
- No preinstall/postinstall scripts
- No compiled binaries in the tarball

---

## Known unknowns

Documented so we don't pretend we've thought of everything:

1. **ML-KEM-768 novel attacks** — NIST's post-quantum competition selected ML-KEM after multiple rounds of cryptanalysis. Confidence is high but the algorithm is only ~10 years old. Any advance in lattice reduction could reduce security margins.
2. **X25519 side channels in Node** — Node's X25519 implementation relies on OpenSSL. Any side-channel vulnerability there propagates here.
3. **HKDF composition edge cases** — Our combination of X25519 secret + ML-KEM secret via HKDF follows Signal PQXDH and Cloudflare's hybrid TLS design. If those designs have a subtle flaw, this library inherits it.
4. **Ratchet edge cases** — Our symmetric ratchet is simpler than Signal Double Ratchet but has similar attack surface. Session-boundary bugs, sessionId collisions, and message-counter overflow are documented risks.
5. **JSON wire format** — Base64url-wrapped JSON is not the fastest or smallest wire format. It's chosen for debuggability during beta. It also inherits any JSON parsing vulnerabilities in the receiving environment.

---

## Version history

- **v0.2.0-beta.0**: Double Ratchet (post-compromise security, out-of-order delivery), hybrid KEM combiner v2, sealed boxes, cascade AEAD, and the locked `yoxall/2` wire format (WIRE_FORMAT.md). Advisories YOXALL-2026-001, -002 and -003 published.
- **v0.1.0-beta.0** — Initial public beta. PQ-hybrid KEM, AEAD, symmetric ratcheting. Aggressive experimental labeling. Threat model established.

---

## How to report vulnerabilities

See [SECURITY.md](SECURITY.md) for the responsible-disclosure process.

Please report all cryptographic findings — even ones you're unsure of. Accepted reports are credited in [SECURITY_ADVISORIES.md](SECURITY_ADVISORIES.md) alongside the corresponding fix.
