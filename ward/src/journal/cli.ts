/**
 * `weave-ward journal …`: review and undo what an agent wrote.
 *
 *   journal [--session=ID] [--capsule=ID] [--json]   History of journaled writes (the default)
 *   journal diff <id>                                What one write changed
 *   journal revert <id…> | --session=ID | --capsule=ID [--force]
 *                                                    Put files back as they were, newest first
 *
 * --agent=NAME picks the agent's journal; otherwise the agent named in the
 * WARD.md here ($WEAVE_WARD_PATH or ./WARD.md), else "default".
 */

import { existsSync, readFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import { parseWard } from "../parser/index.js";
import type { WardPolicy } from "../types.js";
import { finalizePending, journalDir, journalEntries, readObject, revertMany, unifiedDiff, type JournalEntry } from "./index.js";

type Out = { ok: (s: string) => void; err: (s: string) => void };

const opt = (args: string[], name: string) => args.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3);

function policyHere(cwd: string, agentFlag?: string): WardPolicy {
  const file = process.env.WEAVE_WARD_PATH ?? resolve(cwd, "WARD.md");
  let policy: WardPolicy | undefined;
  if (existsSync(file)) {
    try { policy = parseWard(readFileSync(file, "utf8")); } catch { /* fall through */ }
  }
  const agent = agentFlag ?? policy?.agent ?? "default";
  return { ...(policy ?? {}), agent, journal: { enabled: true, ...(policy?.journal ?? {}) } } as WardPolicy;
}

function status(e: JournalEntry): string {
  if (e.reverted) return e.reverted.forced ? "reverted (forced)" : "reverted";
  if (!e.after) return "pending";
  if (!e.applied) return "not applied";
  return e.op === "delete" ? "deleted" : e.before.exists ? "changed" : "created";
}

export function runJournal(args: string[], out: Out = { ok: console.log, err: console.error }, cwd = process.cwd()): number {
  const [first, ...more] = args;
  const sub = first && !first.startsWith("--") ? first : "history";
  const rest = sub === first ? more : args;
  const policy = policyHere(cwd, opt(rest, "agent"));
  const agent = policy.agent ?? "default";
  finalizePending(policy, agent);
  const all = journalEntries(agent);
  const show = (p: string) => (p.startsWith(cwd) ? relative(cwd, p) || "." : p);

  if (sub === "history") {
    const session = opt(rest, "session"), capsule = opt(rest, "capsule");
    const list = all.filter((e) => (!session || e.session === session) && (!capsule || e.capsule?.startsWith(capsule)));
    if (rest.includes("--json")) { out.ok(JSON.stringify(list, null, 2)); return 0; }
    if (!list.length) { out.ok(`No journaled writes for agent "${agent}" (${journalDir(agent)}).`); return 0; }
    for (const e of list) {
      const tags = [e.session && `session ${e.session.slice(0, 8)}`, e.capsule && `capsule ${e.capsule.slice(0, 8)}`, e.receipt && `receipt ${e.receipt.slice(7, 15)}`].filter(Boolean).join(" · ");
      out.ok(`#${String(e.id).padEnd(4)} ${e.at.slice(0, 19).replace("T", " ")}  ${e.tool.padEnd(14)} ${status(e).padEnd(17)} ${show(e.path)}${tags ? `  (${tags})` : ""}`);
    }
    return 0;
  }

  if (sub === "diff") {
    const id = Number(rest.find((a) => !a.startsWith("--")));
    const e = all.find((x) => x.id === id);
    if (!e) { out.err(`Usage: weave-ward journal diff <id>  (no entry ${id || ""} for agent "${agent}")`); return 2; }
    if (!e.after) { out.err(`Entry ${id} has no after state yet.`); return 1; }
    const dir = journalDir(agent);
    const text = (s: typeof e.before) => (s.exists ? (s.stored ? readObject(dir, s).toString("utf8") : null) : "");
    const a = text(e.before), b = text(e.after);
    out.ok(`#${e.id} ${e.tool} · ${status(e)} · ${e.path}`);
    if (a === null || b === null) { out.ok(`  contents weren't kept (too big or not a regular file): ${e.before.hash ?? "absent"} → ${e.after.hash ?? "absent"}`); return 0; }
    if (a.includes("\u0000") || b.includes("\u0000")) { out.ok(`  binary file: ${e.before.hash ?? "absent"} → ${e.after.hash ?? "absent"}`); return 0; }
    out.ok(e.applied ? unifiedDiff(a, b, show(e.path)) : "  (no change)");
    return 0;
  }

  if (sub === "revert") {
    const session = opt(rest, "session"), capsule = opt(rest, "capsule");
    let ids = rest.filter((a) => !a.startsWith("--")).map(Number).filter((n) => Number.isInteger(n) && n > 0);
    if (session || capsule) {
      ids = all.filter((e) => e.applied && !e.reverted && (!session || e.session === session) && (!capsule || e.capsule?.startsWith(capsule))).map((e) => e.id);
    }
    if (!ids.length) { out.err("Usage: weave-ward journal revert <id…> | --session=ID | --capsule=ID [--force]"); return 2; }
    let failed = 0;
    for (const r of revertMany(agent, ids, { force: rest.includes("--force") })) {
      if (r.ok) out.ok(`✓ #${r.id} reverted: ${show(r.path)}`);
      else { failed++; out.err(`✗ #${r.id}: ${r.reason}`); }
    }
    return failed ? 1 : 0;
  }

  out.err("Usage: weave-ward journal [history] | diff <id> | revert <id…> | --session=ID | --capsule=ID [--force]");
  return 2;
}
