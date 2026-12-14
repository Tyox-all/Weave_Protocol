/**
 * Write journal (Ward 0.3.17): every file write an agent makes, recorded
 * with its before and after contents, tied to its signed receipt and intent
 * capsule, and revertible.
 *
 * Turned on in WARD.md:
 *
 *   ## Journal
 *   enabled: true
 *   encrypt: true        # optional: seal stored contents with Yoxallismus
 *
 * HOW IT WORKS
 *   - When Ward allows a write or delete (or holds one for approval), it
 *     snapshots each target file BEFORE the tool runs.
 *   - The AFTER state is captured the next time Ward sees a tool call for
 *     that agent, or when you run `weave-ward journal`. This works in every
 *     harness, without needing a post-tool hook. If the file didn't change,
 *     the write wasn't applied (denied by a person, or it failed).
 *   - Writes made inside shell commands aren't journaled: which files a
 *     command changes can't be known in advance.
 *
 * STORAGE (append-only, owner-only permissions)
 *   <journal dir>/<agent>/entries.jsonl   one JSON line per event
 *   <journal dir>/<agent>/objects/<hash>  file contents by SHA-256
 *   The journal dir is $WEAVE_JOURNAL_DIR, ~/.weave/journal, or the temp
 *   fallback when ~/.weave can't be written.
 *
 * Recording never changes a decision and never throws into the hook.
 */

import { createHash } from "node:crypto";
import {
  appendFileSync, chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { WardPolicy } from "../types.js";
import { fileTargets, type EvaluateOptions } from "../enforcer/toolcall.js";
import { stateDir } from "../statedir.js";
import { loadYoxallismus, intentFilePath } from "../intent/index.js";

export interface Snapshot {
  exists: boolean;
  /** sha256:<hex> of the contents */
  hash?: string;
  size?: number;
  /** Contents are kept in objects/ (false: too big, or not a regular file) */
  stored?: boolean;
  /** Contents are sealed with Yoxallismus */
  sealed?: boolean;
}

export interface JournalWrite {
  type: "write";
  id: number;
  at: string;
  agent: string;
  session?: string;
  surface?: string;
  tool: string;
  op: "write" | "delete";
  path: string;
  decision: "allow" | "require_approval";
  /** Hash of the signed receipt for this decision, if receipts are on */
  receipt?: string;
  /** The intent capsule in force, if any */
  capsule?: string;
  before: Snapshot;
}

export interface JournalAfter { type: "after"; id: number; at: string; after: Snapshot }
export interface JournalRevert { type: "revert"; id: number; at: string; forced: boolean; restored: Snapshot }
type Line = JournalWrite | JournalAfter | JournalRevert;

/** One write, with what happened to it since. */
export interface JournalEntry extends JournalWrite {
  after?: Snapshot;
  /** The write changed the file */
  applied?: boolean;
  reverted?: { at: string; forced: boolean };
}

const DEFAULT_MAX_KB = 1024;
const safeName = (agent: string) => (agent || "default").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "default";

/** Folder holding every agent's journal. */
export function journalRoot(): string {
  return process.env.WEAVE_JOURNAL_DIR ?? stateDir("journal");
}

export function journalDir(agent: string): string {
  return join(journalRoot(), safeName(agent));
}

/** Agents that have a journal, by folder name. */
export function journalAgents(): string[] {
  const root = journalRoot();
  if (!existsSync(root)) return [];
  return readdirSync(root, { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(join(root, d.name, "entries.jsonl")))
    .map((d) => d.name)
    .sort();
}

/** Did this agent's journal seal its contents? (So new snapshots match.) */
export function journalEncrypted(agent: string): boolean {
  return journalEntries(agent).some((e) => e.before.sealed || e.after?.sealed);
}

const expand = (p: string) => (p === "~" || p.startsWith("~/") ? join(homedir(), p.slice(1)) : p);
const sha = (b: Buffer) => `sha256:${createHash("sha256").update(b).digest("hex")}`;

// ─── Storage ────────────────────────────────────────────────────

function ensureDir(dir: string): void {
  mkdirSync(join(dir, "objects"), { recursive: true, mode: 0o700 });
}

function readLines(dir: string): Line[] {
  const file = join(dir, "entries.jsonl");
  if (!existsSync(file)) return [];
  const out: Line[] = [];
  for (const l of readFileSync(file, "utf8").split("\n")) {
    if (!l.trim()) continue;
    try { out.push(JSON.parse(l) as Line); } catch { /* a torn last line is skipped */ }
  }
  return out;
}

function append(dir: string, line: Line): void {
  const file = join(dir, "entries.jsonl");
  appendFileSync(file, JSON.stringify(line) + "\n", { mode: 0o600 });
  try { chmodSync(file, 0o600); } catch { /* best effort */ }
}

// Contents are optionally sealed to a hybrid (X25519 + ML-KEM-768) key kept
// beside the receipt keys, so a copied journal is unreadable without it.
/* eslint-disable @typescript-eslint/no-explicit-any */
function journalKeys(): any {
  const y: any = loadYoxallismus();
  if (!y || typeof y.generateHybridKeypair !== "function") throw new Error("encrypt: true needs @weave_protocol/yoxallismus 0.3 or later");
  const path = process.env.WEAVE_JOURNAL_KEY_FILE ?? join(stateDir("keys"), "journal.key");
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(path, y.serializeKeypair(y.generateHybridKeypair()), { mode: 0o600 });
  }
  return { y, keypair: y.deserializeKeypair(readFileSync(path, "utf8")) };
}

function storeObject(dir: string, hash: string, content: Buffer, encrypt: boolean): boolean {
  const name = hash.replace(/^sha256:/, "");
  const file = join(dir, "objects", encrypt ? `${name}.sealed` : name);
  if (existsSync(file)) return encrypt;
  if (encrypt) {
    const { y, keypair } = journalKeys();
    const sealed = y.seal(y.publicKeyOf(keypair), new Uint8Array(content), { aad: new TextEncoder().encode(hash) });
    writeFileSync(file, y.serializeSealed(sealed), { mode: 0o600 });
    return true;
  }
  writeFileSync(file, content, { mode: 0o600 });
  return false;
}

/** The stored contents for a snapshot, checked against its hash. */
export function readObject(dir: string, snap: Snapshot): Buffer {
  if (!snap.hash || !snap.stored) throw new Error("contents weren't kept for this snapshot");
  const name = snap.hash.replace(/^sha256:/, "");
  let content: Buffer;
  if (snap.sealed) {
    const { y, keypair } = journalKeys();
    const sealed = y.deserializeSealed(readFileSync(join(dir, "objects", `${name}.sealed`), "utf8"));
    content = Buffer.from(y.open(keypair, sealed, { aad: new TextEncoder().encode(snap.hash) }));
  } else {
    content = readFileSync(join(dir, "objects", name));
  }
  if (sha(content) !== snap.hash) throw new Error(`stored contents for ${snap.hash} don't match their hash`);
  return content;
}

function snapshot(dir: string, path: string, maxKb: number, encrypt: boolean): Snapshot {
  const p = expand(path);
  let st;
  try { st = lstatSync(p); } catch { return { exists: false }; }
  if (!st.isFile()) return { exists: true, stored: false };
  const content = readFileSync(p);
  const hash = sha(content);
  if (content.length > maxKb * 1024) return { exists: true, hash, size: content.length, stored: false };
  const sealed = storeObject(dir, hash, content, encrypt);
  return { exists: true, hash, size: content.length, stored: true, ...(sealed ? { sealed: true } : {}) };
}

// ─── Recording (called from the evaluator) ──────────────────────

function activeCapsule(policy: WardPolicy, cwd?: string): string | undefined {
  if (!policy.intent?.required) return undefined;
  try {
    const id = JSON.parse(readFileSync(intentFilePath(policy, cwd), "utf8")).id;
    return typeof id === "string" ? id : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Capture the after state of this agent's writes that don't have one yet.
 * Run before each new tool call is recorded, and by the CLI.
 */
export function finalizePending(policy: WardPolicy, agent = policy.agent ?? "default"): number {
  const dir = journalDir(agent);
  const lines = readLines(dir);
  const done = new Set(lines.filter((l) => l.type === "after").map((l) => l.id));
  const pending = lines.filter((l): l is JournalWrite => l.type === "write" && !done.has(l.id));
  if (!pending.length) return 0;
  const maxKb = policy.journal?.maxFileKb ?? DEFAULT_MAX_KB;
  for (const w of pending) {
    append(dir, { type: "after", id: w.id, at: new Date().toISOString(), after: snapshot(dir, w.path, maxKb, !!policy.journal?.encrypt) });
  }
  return pending.length;
}

/**
 * Record the files this call is about to write or delete. Returns the ids of
 * the new entries. Never throws.
 */
export function recordWrites(
  policy: WardPolicy,
  toolName: string,
  args: Record<string, unknown> | undefined,
  decision: string,
  opts: EvaluateOptions & { session?: string; surface?: string; receipt?: string } = {},
): number[] {
  if (!policy.journal?.enabled) return [];
  try {
    const agent = policy.agent ?? "default";
    const dir = journalDir(agent);
    ensureDir(dir);
    // The previous call has run by now: capture what it did
    finalizePending(policy, agent);
    if (decision !== "allow" && decision !== "require_approval") return [];
    const targets = fileTargets(toolName, args, opts).filter((t) => t.op === "write" || t.op === "delete");
    if (!targets.length) return [];
    const lines = readLines(dir);
    let id = lines.reduce((m, l) => Math.max(m, l.id), 0);
    const capsule = activeCapsule(policy, opts.cwd);
    const maxKb = policy.journal.maxFileKb ?? DEFAULT_MAX_KB;
    const ids: number[] = [];
    for (const t of targets) {
      id += 1;
      append(dir, {
        type: "write", id, at: new Date().toISOString(), agent,
        ...(opts.session ? { session: opts.session } : {}), ...(opts.surface ? { surface: opts.surface } : {}),
        tool: toolName, op: t.op as "write" | "delete", path: expand(t.path), decision: decision as "allow" | "require_approval",
        ...(opts.receipt ? { receipt: opts.receipt } : {}), ...(capsule ? { capsule } : {}),
        before: snapshot(dir, t.path, maxKb, !!policy.journal.encrypt),
      });
      ids.push(id);
    }
    return ids;
  } catch (err) {
    if (process.env.WEAVE_JOURNAL_DEBUG) process.stderr.write(`[ward] journal not written: ${err instanceof Error ? err.message : String(err)}\n`);
    return [];
  }
}

// ─── Reading and reverting ──────────────────────────────────────

const same = (a: Snapshot | undefined, b: Snapshot | undefined) =>
  !!a && !!b && a.exists === b.exists && (a.exists ? a.hash !== undefined && a.hash === b.hash : true);

/** Every journaled write for an agent, oldest first, with its after state and any revert. */
export function journalEntries(agent: string): JournalEntry[] {
  const lines = readLines(journalDir(agent));
  const byId = new Map<number, JournalEntry>();
  for (const l of lines) {
    if (l.type === "write") byId.set(l.id, { ...l });
    else if (l.type === "after") {
      const e = byId.get(l.id);
      if (e) { e.after = l.after; e.applied = !same(e.before, l.after); }
    } else if (l.type === "revert") {
      const e = byId.get(l.id);
      if (e) e.reverted = { at: l.at, forced: l.forced };
    }
  }
  return [...byId.values()];
}

/** Where a write stands, in words. */
export function journalStatus(e: JournalEntry): string {
  if (e.reverted) return e.reverted.forced ? "reverted (forced)" : "reverted";
  if (!e.after) return "pending";
  if (!e.applied) return "not applied";
  return e.op === "delete" ? "deleted" : e.before.exists ? "changed" : "created";
}

export type JournalDiff =
  | { kind: "text"; entry: JournalEntry; diff: string }
  | { kind: "pending" | "unchanged" | "binary" | "not-kept"; entry: JournalEntry; before?: string; after?: string };

/** What one write changed: a unified diff for text, or why there isn't one. */
export function journalDiff(agent: string, id: number, label?: string): JournalDiff | undefined {
  const e = journalEntries(agent).find((x) => x.id === id);
  if (!e) return undefined;
  if (!e.after) return { kind: "pending", entry: e };
  if (!e.applied) return { kind: "unchanged", entry: e };
  const dir = journalDir(agent);
  const text = (s: Snapshot) => (s.exists ? (s.stored ? readObject(dir, s).toString("utf8") : null) : "");
  const a = text(e.before), b = text(e.after);
  if (a === null || b === null) return { kind: "not-kept", entry: e, before: e.before.hash, after: e.after.hash };
  if (a.includes("\u0000") || b.includes("\u0000")) return { kind: "binary", entry: e, before: e.before.hash, after: e.after.hash };
  return { kind: "text", entry: e, diff: unifiedDiff(a, b, label ?? e.path) };
}

export type RevertResult = { id: number; ok: true; path: string } | { id: number; ok: false; reason: string };

/**
 * Put a file back as it was before a journaled write. Refuses if the file
 * has changed since the write (someone edited it afterwards) unless `force`,
 * and if the before contents weren't kept.
 */
export function revertWrite(agent: string, id: number, opts: { force?: boolean } = {}): RevertResult {
  const dir = journalDir(agent);
  const e = journalEntries(agent).find((x) => x.id === id);
  if (!e) return { id, ok: false, reason: `no journal entry ${id} for agent "${agent}"` };
  if (e.reverted) return { id, ok: false, reason: `entry ${id} was already reverted at ${e.reverted.at}` };
  if (!e.after) return { id, ok: false, reason: `entry ${id} has no after state yet: run 'weave-ward journal' first` };
  if (!e.applied) return { id, ok: false, reason: `entry ${id} didn't change the file: nothing to revert` };
  if (e.before.exists && !e.before.stored) return { id, ok: false, reason: `entry ${id}'s earlier contents weren't kept (too big, or not a regular file)` };
  const now = snapshotHashOnly(e.path);
  if (!same(now, e.after) && !opts.force) {
    return { id, ok: false, reason: `${e.path} has changed since this write; revert anyway with --force` };
  }
  if (e.before.exists) {
    const content = readObject(dir, e.before);
    mkdirSync(dirname(e.path), { recursive: true });
    writeFileSync(e.path, content);
  } else {
    rmSync(e.path, { force: true });
  }
  append(dir, { type: "revert", id, at: new Date().toISOString(), forced: !!opts.force && !same(now, e.after), restored: e.before });
  return { id, ok: true, path: e.path };
}

function snapshotHashOnly(path: string): Snapshot {
  try {
    const st = statSync(path);
    if (!st.isFile()) return { exists: true };
    return { exists: true, hash: sha(readFileSync(path)) };
  } catch {
    return { exists: false };
  }
}

/** Revert a set of entries newest first, so each file ends where it started. */
export function revertMany(agent: string, ids: number[], opts: { force?: boolean } = {}): RevertResult[] {
  return [...ids].sort((a, b) => b - a).map((id) => revertWrite(agent, id, opts));
}

/** Line-by-line diff of two texts, unified style (small files; no context trimming beyond 3 lines). */
export function unifiedDiff(before: string, after: string, label: string): string {
  const a = before.split("\n"), b = after.split("\n");
  if (a.length * b.length > 4_000_000) return `${label}: too large to diff here (${a.length} → ${b.length} lines)`;
  // LCS table, then walk it
  const n = a.length, m = b.length;
  const dp: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
  const ops: Array<[" " | "-" | "+", string]> = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { ops.push([" ", a[i]]); i++; j++; }
    else if (dp[i + 1][j] >= dp[i][j + 1]) ops.push(["-", a[i++]]);
    else ops.push(["+", b[j++]]);
  }
  while (i < n) ops.push(["-", a[i++]]);
  while (j < m) ops.push(["+", b[j++]]);
  const keep = new Set<number>();
  ops.forEach(([k], idx) => { if (k !== " ") for (let d = -3; d <= 3; d++) keep.add(idx + d); });
  const out = [`--- ${label} (before)`, `+++ ${label} (after)`];
  let last = -2;
  ops.forEach(([k, text], idx) => {
    if (!keep.has(idx)) return;
    if (idx !== last + 1) out.push("@@");
    out.push(`${k}${text}`);
    last = idx;
  });
  return out.join("\n");
}
