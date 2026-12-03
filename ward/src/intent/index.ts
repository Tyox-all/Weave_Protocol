/**
 * Intent capsules (Ward 0.4.0): every tool call must stay inside the signed
 * scope of what the agent was asked to do.
 *
 * A capsule is issued, with a key the agent never holds, by whoever starts
 * the task (`weave-ward intent issue`). It is signed with Yoxallismus's
 * post-quantum hybrid signature (Ed25519 + ML-DSA-65), so the agent, or a
 * prompt injection steering it, can't widen or rewrite it. WARD.md turns it
 * on with an `## Intent` section:
 *
 *   ## Intent
 *   required: true
 *   on_drift: ask        # or deny
 *
 * Ward decides a call outside the capsule's scope as drift: it needs
 * approval ("ask", the default) or is denied ("deny"). A capsule that is
 * missing, tampered with, expired, for another agent or from an untrusted
 * key is always denied: intent enforcement fails closed.
 *
 * The scope is checked by turning it into a WARD policy and running Ward's
 * own evaluator over it, so paths, URLs, shell commands and capabilities are
 * matched exactly as in WARD.md. A capsule only narrows WARD.md: a call must
 * pass both.
 *
 * Yoxallismus is an optional peer dependency, loaded only when WARD.md asks
 * for intent. Without it, a policy that requires intent denies every call.
 */

import { createRequire } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import type { WardPolicy } from "../types.js";
import { parseWard } from "../parser/index.js";
import { evaluateToolCall, type EvaluateOptions, type ToolCallCheck } from "../enforcer/toolcall.js";

// The parts of @weave_protocol/yoxallismus (0.3+) that Ward uses
interface YoxIntent {
  id: string;
  goal: string;
  scope: { capabilities?: string[]; read?: string[]; write?: string[]; list?: string[]; urls?: string[] };
  issuedAt: string;
  expiresAt: string;
  agent?: string;
}
interface Yox {
  deserializeIntent(s: string): YoxIntent;
  verifyIntent(c: YoxIntent, opts: { trusted: unknown[]; now?: Date }): { ok: true } | { ok: false; reason: string };
  deserializeVerifyKey(s: string): unknown;
}

let yox: Yox | null | undefined;

/** Yoxallismus, if it is installed and new enough; null otherwise. */
export function loadYoxallismus(): Yox | null {
  if (yox !== undefined) return yox;
  // Intent enforcement was asked for in WARD.md; don't print the library's beta banner on every hook call
  process.env.YOXALL_SILENCE_BETA_WARNING ??= "1";
  try {
    const mod = createRequire(import.meta.url)("@weave_protocol/yoxallismus") as Partial<Yox>;
    yox = typeof mod.verifyIntent === "function" && typeof mod.deserializeIntent === "function" ? (mod as Yox) : null;
  } catch {
    yox = null;
  }
  return yox;
}

/** Where the capsule is read from: $WEAVE_INTENT_FILE, WARD.md's `capsule`, or <cwd>/.weave/intent.json. */
export function intentFilePath(policy: WardPolicy, cwd = process.cwd()): string {
  const p = process.env.WEAVE_INTENT_FILE ?? policy.intent?.capsule ?? join(".weave", "intent.json");
  return isAbsolute(p) ? p : resolve(cwd, p);
}

/** File of trusted issuer keys, one yoxall-sig-pub envelope per line. */
export function trustedIntentKeysPath(): string {
  return process.env.WEAVE_INTENT_TRUSTED_KEYS ?? join(homedir(), ".weave", "trusted-intent-keys");
}

/** The trusted issuer keys, as yoxall-sig-pub envelopes (one JSON per line; # comments allowed). */
export function readTrustedIntentKeyLines(): string[] {
  const path = trustedIntentKeysPath();
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
}

// The scope as a WARD policy. Yoxallismus refuses scope entries with quotes
// or control characters, so they can't change the policy's meaning; values
// are quoted anyway.
function scopePolicy(s: YoxIntent["scope"]): WardPolicy {
  const q = (v: string) => JSON.stringify(v);
  const fs = [
    ...(s.read ?? []).map((g) => `  - read: ${q(g)}`),
    ...(s.write ?? []).map((g) => `  - write: ${q(g)}`),
    ...(s.list ?? []).map((g) => `  - list: ${q(g)}`),
  ];
  const urls = (s.urls ?? []).map((u) => `  - url: ${q(u)}`);
  const caps = s.capabilities ? `allow:\n${s.capabilities.map((c) => `  - ${q(c)}`).join("\n")}\ndefault: deny` : "default: allow";
  const md = [
    "---", 'ward: "1.0"', "agent: intent-capsule", "---", "",
    "## Filesystem", "", ...(fs.length ? ["allow:", ...fs] : []), "default: deny", "",
    "## Network", "", ...(urls.length ? ["allow:", ...urls] : []), "default: deny", "",
    "## Capabilities", "", caps, "",
  ].join("\n");
  return parseWard(md);
}

const SCOPE_CHECKS = new Set(["capability", "filesystem", "network", "command"]);
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * The intent check for one tool call, or undefined if WARD.md doesn't ask
 * for intent or the call is inside the capsule.
 */
export function checkIntent(
  policy: WardPolicy,
  toolName: string,
  args: Record<string, unknown> | undefined,
  opts: EvaluateOptions = {},
  now = new Date(),
): ToolCallCheck | undefined {
  if (!policy.intent?.required) return undefined;
  const deny = (reason: string): ToolCallCheck => ({ type: "intent", decision: "deny", reason, severity: "critical" });

  const y = loadYoxallismus();
  if (!y) return deny("WARD.md requires an intent capsule, but @weave_protocol/yoxallismus 0.3 or later isn't installed alongside Ward. Install it: npm i @weave_protocol/yoxallismus");

  const file = intentFilePath(policy, opts.cwd);
  if (!existsSync(file)) return deny(`WARD.md requires an intent capsule, and there is none at ${file}. Issue one with 'weave-ward intent issue'.`);

  let capsule: YoxIntent;
  let trusted: unknown[];
  try {
    capsule = y.deserializeIntent(readFileSync(file, "utf8"));
    trusted = readTrustedIntentKeyLines().map((l) => y.deserializeVerifyKey(l));
  } catch (err) {
    return deny(`The intent capsule at ${file} can't be read: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!trusted.length) return deny(`No trusted intent keys: add the issuer's public key to ${trustedIntentKeysPath()} ('weave-ward intent trust').`);
  const v = y.verifyIntent(capsule, { trusted, now });
  if (!v.ok) return deny(`Intent capsule refused: ${v.reason}.`);
  if (capsule.agent && policy.agent && capsule.agent !== policy.agent) return deny(`Intent capsule ${capsule.id} is for agent "${capsule.agent}", not "${policy.agent}".`);

  const inside = evaluateToolCall(scopePolicy(capsule.scope), toolName, args, opts);
  const out = inside.checks.find((ch) => SCOPE_CHECKS.has(ch.type) && ch.decision !== "allow");
  if (!out) return undefined;
  const ask = policy.intent.onDrift !== "deny";
  return {
    type: "intent",
    decision: ask ? "require_approval" : "deny",
    reason: `Outside the intent capsule ("${clip(capsule.goal, 80)}", ${capsule.id.slice(0, 8)}): ${out.reason ?? "not in its scope"}`,
    severity: "high",
    ...(out.subject ? { subject: out.subject } : {}),
  };
}
