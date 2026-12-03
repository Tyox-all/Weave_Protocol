/**
 * `weave-ward intent …`: issue and inspect signed intent capsules.
 *
 *   intent keygen [--force]               Create your issuer key (~/.weave/keys/intent-issuer.json) and trust it here
 *   intent trust <public-key-file>        Trust another issuer's public key on this machine
 *   intent issue --goal=TEXT [--read=GLOB …] [--write=GLOB …] [--list=GLOB …] [--url=GLOB …]
 *                [--cap=NAME …] [--ttl=2h] [--agent=NAME] [--out=.weave/intent.json] [--key=FILE]
 *   intent show [file]                    Check a capsule and print what it allows
 *
 * The issuer key never goes to the agent: issue capsules from your own
 * shell, outside the agent's session.
 */

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { loadYoxallismus, trustedIntentKeysPath, readTrustedIntentKeyLines } from "./index.js";

type Out = { ok: (s: string) => void; err: (s: string) => void };

/* eslint-disable @typescript-eslint/no-explicit-any */
type YoxFull = any;

export function issuerKeyPath(): string {
  return process.env.WEAVE_INTENT_KEY_FILE ?? join(homedir(), ".weave", "keys", "intent-issuer.json");
}

/** "90s", "30m", "2h", "1d" → seconds */
export function parseTtl(s: string): number {
  const m = /^(\d+)\s*([smhd])$/.exec(s.trim());
  if (!m) throw new Error(`--ttl must look like 30m, 2h or 1d, not "${s}"`);
  return Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[m[2] as "s" | "m" | "h" | "d"];
}

const all = (args: string[], name: string) => args.filter((a) => a.startsWith(`--${name}=`)).map((a) => a.slice(name.length + 3));
const one = (args: string[], name: string) => all(args, name).at(-1);
// Paths in a capsule are absolute, so the capsule means the same wherever Ward runs
const absolute = (g: string, cwd: string) => (isAbsolute(g) || g.startsWith("~") ? g : resolve(cwd, g));

export function runIntent(args: string[], out: Out = { ok: console.log, err: console.error }, cwd = process.cwd()): number {
  const [sub, ...rest] = args;
  const y: YoxFull = loadYoxallismus();
  if (!y || typeof y.issueIntent !== "function") {
    out.err("Intent capsules need @weave_protocol/yoxallismus 0.3 or later: npm i @weave_protocol/yoxallismus");
    return 2;
  }

  if (sub === "keygen") {
    const path = issuerKeyPath();
    if (existsSync(path) && !rest.includes("--force")) {
      out.err(`${path} already exists. Use --force to replace it (capsules it issued stop being trusted here).`);
      return 1;
    }
    const key = y.generateSigningKey();
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(path, y.serializeSigningKey(key) + "\n", { mode: 0o600 });
    chmodSync(path, 0o600);
    trust(y.serializeVerifyKey(key), y);
    out.ok(`Issuer key ${y.keyIdOf(key)} written to ${path} (keep it private; never give it to the agent)`);
    out.ok(`Trusted on this machine via ${trustedIntentKeysPath()}`);
    out.ok(`Public key, for 'weave-ward intent trust' on other machines:\n${y.serializeVerifyKey(key)}`);
    return 0;
  }

  if (sub === "trust") {
    const file = rest.find((a) => !a.startsWith("--"));
    if (!file) { out.err("Usage: weave-ward intent trust <public-key-file>"); return 2; }
    const line = readFileSync(resolve(cwd, file), "utf8").trim();
    const added = trust(line, y);
    out.ok(added ? `Trusted issuer key ${y.keyIdOf(y.deserializeVerifyKey(line))}` : "That key is already trusted.");
    return 0;
  }

  if (sub === "issue") {
    const goal = one(rest, "goal");
    if (!goal) { out.err('Usage: weave-ward intent issue --goal="…" [--read=GLOB] [--write=GLOB] [--list=GLOB] [--url=GLOB] [--cap=NAME] [--ttl=2h] [--agent=NAME] [--out=FILE]'); return 2; }
    const keyFile = one(rest, "key") ?? issuerKeyPath();
    if (!existsSync(keyFile)) { out.err(`No issuer key at ${keyFile}. Create one with 'weave-ward intent keygen'.`); return 1; }
    const key = y.deserializeSigningKey(readFileSync(keyFile, "utf8"));
    const scope: Record<string, string[]> = {};
    for (const [flag, field] of [["read", "read"], ["write", "write"], ["list", "list"]] as const) {
      const v = all(rest, flag).map((g) => absolute(g, cwd));
      if (v.length) scope[field] = v;
    }
    if (all(rest, "url").length) scope.urls = all(rest, "url");
    if (all(rest, "cap").length) scope.capabilities = all(rest, "cap");
    const capsule = y.issueIntent(key, { goal, scope, ttlSeconds: parseTtl(one(rest, "ttl") ?? "2h"), agent: one(rest, "agent") });
    const dest = resolve(cwd, one(rest, "out") ?? join(".weave", "intent.json"));
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, y.serializeIntent(capsule) + "\n");
    out.ok(`Intent capsule ${capsule.id} written to ${dest}`);
    out.ok(describe(capsule));
    return 0;
  }

  if (sub === "show") {
    const file = resolve(cwd, rest.find((a) => !a.startsWith("--")) ?? join(".weave", "intent.json"));
    if (!existsSync(file)) { out.err(`No capsule at ${file}`); return 1; }
    const capsule = y.deserializeIntent(readFileSync(file, "utf8"));
    const trusted = readTrustedIntentKeyLines().map((l: string) => y.deserializeVerifyKey(l));
    const v = y.verifyIntent(capsule, { trusted });
    out.ok(v.ok ? `✓ Valid intent capsule ${capsule.id}, issued by ${y.keyIdOf(capsule.issuer)}` : `✗ ${v.reason}`);
    out.ok(describe(capsule));
    return v.ok ? 0 : 1;
  }

  out.err("Usage: weave-ward intent keygen | trust <file> | issue --goal=… | show [file]");
  return 2;
}

function trust(line: string, y: YoxFull): boolean {
  const key = y.deserializeVerifyKey(line); // validates
  const id = y.keyIdOf(key);
  const existing = readTrustedIntentKeyLines().map((l: string) => y.keyIdOf(y.deserializeVerifyKey(l)));
  if (existing.includes(id)) return false;
  const path = trustedIntentKeysPath();
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  appendFileSync(path, y.serializeVerifyKey(key) + "\n", { mode: 0o600 });
  return true;
}

function describe(c: { goal: string; scope: Record<string, string[] | undefined>; issuedAt: string; expiresAt: string; agent?: string }): string {
  const s = c.scope;
  const lines = [`  goal:    ${c.goal}`, `  valid:   ${c.issuedAt} → ${c.expiresAt}`];
  if (c.agent) lines.push(`  agent:   ${c.agent}`);
  lines.push(`  read:    ${s.read?.join(", ") || "(nothing)"}`);
  lines.push(`  write:   ${s.write?.join(", ") || "(nothing)"}`);
  if (s.list) lines.push(`  list:    ${s.list.join(", ")}`);
  lines.push(`  urls:    ${s.urls?.join(", ") || "(none)"}`);
  lines.push(`  tools:   ${s.capabilities?.join(", ") || "(any capability WARD.md allows)"}`);
  return lines.join("\n");
}
