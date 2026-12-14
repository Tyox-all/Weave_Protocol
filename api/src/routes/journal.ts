/**
 * Write journal routes (api 1.7.0): Ward's record of every file an agent
 * wrote, for the dashboard.
 *
 *   GET  /api/v1/journal                    every agent's journaled writes, newest first
 *   GET  /api/v1/journal/:agent/:id/diff    what one write changed
 *   POST /api/v1/journal/:agent/revert      put files back: { ids } or { session } or { capsule }, optional force
 *
 * Reads come from the same journal the `weave-ward journal` CLI uses
 * ($WEAVE_JOURNAL_DIR or ~/.weave/journal), on the machine the API runs on.
 *
 * Revert changes files, so on top of the API's Host check and API key, it
 * accepts only a JSON request carrying `X-Weave-Action: revert`, and refuses
 * any request whose Origin isn't this API itself. A browser won't send a
 * custom header cross-site without a CORS preflight, which this API refuses,
 * so another website can't trigger a revert, even when no API key is set.
 * Turn revert off entirely with WEAVE_JOURNAL_REVERT=0.
 */

import { Router, type Request, type Response } from 'express';
import {
  finalizePending, journalAgents, journalDiff, journalEncrypted, journalEntries, journalRoot, journalStatus, revertMany,
  type JournalEntry,
} from '@weave_protocol/ward';

const router = Router();
const MAX_ENTRIES = Number(process.env.WEAVE_JOURNAL_MAX || 500);
const REVERT_ENABLED = process.env.WEAVE_JOURNAL_REVERT !== '0';

const view = (e: JournalEntry) => ({
  id: e.id, at: e.at, agent: e.agent, session: e.session, surface: e.surface,
  tool: e.tool, op: e.op, path: e.path, decision: e.decision,
  status: journalStatus(e), applied: e.applied ?? null, reverted: e.reverted ?? null,
  receipt: e.receipt, capsule: e.capsule,
});

/** Capture after states first, as the CLI does: the agent's last write has run by now. */
function refresh(agent: string): void {
  try {
    finalizePending({ agent, journal: { enabled: true, encrypt: journalEncrypted(agent) } } as never, agent);
  } catch { /* reading still works */ }
}

router.get('/', (_req: Request, res: Response) => {
  const agents = journalAgents().map((agent) => {
    refresh(agent);
    const entries = journalEntries(agent);
    return { agent, total: entries.length, entries: entries.slice(-MAX_ENTRIES).reverse().map(view) };
  });
  res.json({ root: journalRoot(), revert: REVERT_ENABLED, agents });
});

router.get('/:agent/:id/diff', (req: Request, res: Response) => {
  const agent = String(req.params.agent);
  const id = Number(req.params.id);
  if (!journalAgents().includes(agent) || !Number.isInteger(id)) return res.status(404).json({ error: 'No such journal entry' });
  try {
    const d = journalDiff(agent, id);
    if (!d) return res.status(404).json({ error: 'No such journal entry' });
    const { entry, ...rest } = d;
    return res.json({ ...rest, entry: view(entry) });
  } catch (err) {
    return res.status(500).json({ error: `Couldn't read this write's contents: ${err instanceof Error ? err.message : String(err)}` });
  }
});

/** The origin this API is served from, as a browser on it would send it. */
function sameOrigin(req: Request): boolean {
  const origin = req.headers.origin;
  if (!origin) return true; // not a browser cross-site request (curl, the CLI, a same-origin GET-style fetch)
  try {
    const o = new URL(String(origin));
    return o.host.toLowerCase() === String(req.headers.host || '').toLowerCase();
  } catch {
    return false;
  }
}

router.post('/:agent/revert', (req: Request, res: Response) => {
  if (!REVERT_ENABLED) return res.status(403).json({ error: 'Revert is turned off (WEAVE_JOURNAL_REVERT=0). Use `weave-ward journal revert` instead.' });
  if (req.headers['x-weave-action'] !== 'revert' || !req.is('application/json')) {
    return res.status(400).json({ error: 'Revert needs a JSON body and the header X-Weave-Action: revert' });
  }
  if (!sameOrigin(req)) return res.status(403).json({ error: 'Revert is only accepted from this API\'s own dashboard' });
  const agent = String(req.params.agent);
  if (!journalAgents().includes(agent)) return res.status(404).json({ error: 'No journal for this agent' });

  const { ids, session, capsule, force } = (req.body ?? {}) as { ids?: unknown; session?: unknown; capsule?: unknown; force?: unknown };
  refresh(agent);
  let targets: number[];
  if (Array.isArray(ids)) {
    targets = ids.map(Number).filter((n) => Number.isInteger(n) && n > 0);
  } else if (typeof session === 'string' || typeof capsule === 'string') {
    targets = journalEntries(agent)
      .filter((e) => e.applied && !e.reverted && (typeof session !== 'string' || e.session === session) && (typeof capsule !== 'string' || e.capsule === capsule))
      .map((e) => e.id);
  } else {
    return res.status(400).json({ error: 'Give ids, session or capsule' });
  }
  if (!targets.length) return res.status(400).json({ error: 'Nothing to revert' });
  const results = revertMany(agent, targets, { force: force === true });
  const failed = results.filter((r) => !r.ok).length;
  return res.status(failed && failed === results.length ? 409 : 200).json({ results, reverted: results.length - failed, failed });
});

export { router as journalRoutes };
