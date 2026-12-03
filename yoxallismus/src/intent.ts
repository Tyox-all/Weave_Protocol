/**
 * Intent capsules: a signed record of what an agent was asked to do.
 *
 * The person (or orchestrator) who starts a task issues a capsule with a key
 * the agent never holds. It says the goal in plain words and the scope in a
 * form a policy engine can check against every tool call: capabilities,
 * file paths, URLs, an expiry, and optionally which agent it is for. It is
 * signed with the hybrid Ed25519 + ML-DSA-65 signature (context
 * "intent-capsule"), so the agent, or a prompt injection steering it, can't
 * widen or rewrite its own intent: any edit breaks the signature.
 *
 * This module defines the capsule and checks that it is authentic, trusted
 * and current. Deciding whether a tool call is inside the scope is the
 * policy engine's job (Ward does it with its own path and URL rules).
 *
 * SIGNED BYTES
 *   The canonical JSON (keys sorted, no whitespace) of every field except
 *   `sig`, i.e. _type, _version, id, goal, scope, issuedAt, expiresAt,
 *   agent (if set) and issuer.
 */

import { randomBytes } from 'node:crypto';
import { sign, verify, verifyKeyOf, keyIdOf, verifyKeyBytes, type HybridSigningKey, type HybridVerifyKey, type HybridSignature } from './sig.js';
import { serializeVerifyKey, deserializeVerifyKey, WIRE_VERSION_2 } from './wire.js';

export const INTENT_CONTEXT = 'intent-capsule';
export const INTENT_TYPE = 'yoxall-intent';
const MAX_GOAL = 2000;
const MAX_ENTRIES = 64;
const MAX_ENTRY = 1024;
/** Clock skew tolerated on issuedAt */
const SKEW_MS = 5 * 60 * 1000;

export interface IntentScope {
  /** Capabilities the agent may use (Ward capability names, e.g. "file_read", "shell_exec"). Omitted: any. */
  capabilities?: string[];
  /** Path globs the agent may read. */
  read?: string[];
  /** Path globs the agent may write. */
  write?: string[];
  /** Path globs the agent may list. */
  list?: string[];
  /** URL globs the agent may reach. */
  urls?: string[];
}

export interface IntentCapsule {
  id: string;
  goal: string;
  scope: IntentScope;
  issuedAt: string;
  expiresAt: string;
  /** If set, the capsule is only for this agent (WARD.md's `agent`). */
  agent?: string;
  issuer: HybridVerifyKey;
  sig: HybridSignature;
}

export interface IssueOptions {
  goal: string;
  scope: IntentScope;
  /** Lifetime in seconds; or give expiresAt. */
  ttlSeconds?: number;
  expiresAt?: Date;
  agent?: string;
  /** For tests: the issue time. */
  now?: Date;
}

export type IntentCheck = { ok: true; capsule: IntentCapsule } | { ok: false; reason: string };

// ─── Canonical JSON ─────────────────────────────────────────────

function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') {
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}

function body(c: Omit<IntentCapsule, 'sig'>): Record<string, unknown> {
  return {
    _type: INTENT_TYPE,
    _version: WIRE_VERSION_2,
    id: c.id,
    goal: c.goal,
    scope: normalizeScope(c.scope),
    issuedAt: c.issuedAt,
    expiresAt: c.expiresAt,
    agent: c.agent,
    issuer: JSON.parse(serializeVerifyKey(c.issuer)),
  };
}

const signedBytes = (c: Omit<IntentCapsule, 'sig'>) => new TextEncoder().encode(canonical(body(c)));

// ─── Validation ─────────────────────────────────────────────────

const SCOPE_KEYS = ['capabilities', 'read', 'write', 'list', 'urls'] as const;

function normalizeScope(scope: IntentScope): IntentScope {
  const out: IntentScope = {};
  for (const k of SCOPE_KEYS) if (scope[k] !== undefined) out[k] = [...scope[k]!];
  return out;
}

function validate(c: Omit<IntentCapsule, 'sig'>): void {
  if (typeof c.id !== 'string' || !/^[0-9a-f]{32}$/.test(c.id)) throw new Error('intent: id must be 32 hex characters');
  if (typeof c.goal !== 'string' || !c.goal.trim() || c.goal.length > MAX_GOAL) throw new Error(`intent: goal must be 1–${MAX_GOAL} characters`);
  if (!c.scope || typeof c.scope !== 'object' || Array.isArray(c.scope)) throw new Error('intent: scope must be an object');
  for (const k of Object.keys(c.scope)) if (!(SCOPE_KEYS as readonly string[]).includes(k)) throw new Error(`intent: unknown scope field "${k}"`);
  for (const k of SCOPE_KEYS) {
    const v = c.scope[k];
    if (v === undefined) continue;
    if (!Array.isArray(v) || v.length > MAX_ENTRIES) throw new Error(`intent: scope.${k} must be a list of at most ${MAX_ENTRIES} entries`);
    for (const e of v) {
      // Entries become policy rules: no control characters or quotes that could change their meaning
      if (typeof e !== 'string' || !e || e.length > MAX_ENTRY || /[\u0000-\u001f\u007f"'`]/.test(e)) throw new Error(`intent: invalid scope.${k} entry`);
    }
  }
  const issued = Date.parse(c.issuedAt), expires = Date.parse(c.expiresAt);
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued) throw new Error('intent: issuedAt and expiresAt must be ISO times, expiry after issue');
  if (c.agent !== undefined && (typeof c.agent !== 'string' || !c.agent || c.agent.length > 200)) throw new Error('intent: invalid agent');
}

// ─── Issue / verify ─────────────────────────────────────────────

/** Issue and sign a capsule. The signing key is the issuer's; never give it to the agent. */
export function issueIntent(key: HybridSigningKey, opts: IssueOptions): IntentCapsule {
  const now = opts.now ?? new Date();
  const expires = opts.expiresAt ?? (opts.ttlSeconds !== undefined ? new Date(now.getTime() + opts.ttlSeconds * 1000) : undefined);
  if (!expires) throw new Error('intent: give ttlSeconds or expiresAt');
  // Refuse unknown scope fields rather than dropping them: whoever wrote one meant to limit something
  for (const k of Object.keys(opts.scope ?? {})) if (!(SCOPE_KEYS as readonly string[]).includes(k)) throw new Error(`intent: unknown scope field "${k}"`);
  const unsigned: Omit<IntentCapsule, 'sig'> = {
    id: randomBytes(16).toString('hex'),
    goal: opts.goal,
    scope: normalizeScope(opts.scope),
    issuedAt: now.toISOString(),
    expiresAt: expires.toISOString(),
    ...(opts.agent !== undefined ? { agent: opts.agent } : {}),
    issuer: verifyKeyOf(key),
  };
  validate(unsigned);
  return { ...unsigned, sig: sign(key, signedBytes(unsigned), INTENT_CONTEXT) };
}

const sameKey = (a: HybridVerifyKey, b: HybridVerifyKey) => Buffer.from(verifyKeyBytes(a)).equals(Buffer.from(verifyKeyBytes(b)));

/**
 * Is this capsule authentic, from a trusted issuer, and current? The issuer
 * key must match one of `trusted` byte for byte. Never throws.
 */
export function verifyIntent(c: IntentCapsule, opts: { trusted: HybridVerifyKey[]; now?: Date }): IntentCheck {
  try {
    const { sig, ...unsigned } = c;
    validate(unsigned);
    if (!opts.trusted.some((k) => sameKey(k, c.issuer))) return { ok: false, reason: `intent capsule ${c.id} was issued by key ${keyIdOf(c.issuer)}, which is not trusted` };
    if (!verify(c.issuer, signedBytes(unsigned), sig, INTENT_CONTEXT)) return { ok: false, reason: `intent capsule ${c.id} has an invalid signature: it was changed after it was issued` };
    const now = (opts.now ?? new Date()).getTime();
    if (now < Date.parse(c.issuedAt) - SKEW_MS) return { ok: false, reason: `intent capsule ${c.id} is not valid until ${c.issuedAt}` };
    if (now >= Date.parse(c.expiresAt)) return { ok: false, reason: `intent capsule ${c.id} expired at ${c.expiresAt}` };
    return { ok: true, capsule: c };
  } catch (err) {
    return { ok: false, reason: `intent capsule is malformed: ${err instanceof Error ? err.message : String(err)}` };
  }
}

// ─── Wire ───────────────────────────────────────────────────────

const b64 = (u: Uint8Array) => Buffer.from(u).toString('base64url');

/** `yoxall-intent` envelope: the signed body plus `sig`. */
export function serializeIntent(c: IntentCapsule): string {
  return JSON.stringify({ ...body(c), sig: { ctx: c.sig.context, ed25519: b64(c.sig.ed25519), mldsa: b64(c.sig.mldsa) } }, null, 2);
}

export function deserializeIntent(s: string): IntentCapsule {
  const j = JSON.parse(s);
  if (j?._type !== INTENT_TYPE) throw new Error(`yoxall/2: expected ${INTENT_TYPE}, got ${j?._type}`);
  if (j._version !== WIRE_VERSION_2) throw new Error(`yoxall/2: unsupported version ${j._version}`);
  const sig = j.sig;
  if (!sig || typeof sig.ctx !== 'string' || typeof sig.ed25519 !== 'string' || typeof sig.mldsa !== 'string') throw new Error('yoxall/2: missing signature');
  return {
    id: j.id, goal: j.goal, scope: j.scope, issuedAt: j.issuedAt, expiresAt: j.expiresAt,
    ...(j.agent !== undefined ? { agent: j.agent } : {}),
    issuer: deserializeVerifyKey(JSON.stringify(j.issuer)),
    sig: { context: sig.ctx, ed25519: new Uint8Array(Buffer.from(sig.ed25519, 'base64url')), mldsa: new Uint8Array(Buffer.from(sig.mldsa, 'base64url')) },
  };
}
