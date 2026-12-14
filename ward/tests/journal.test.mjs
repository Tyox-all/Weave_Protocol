// Ward 0.3.17: the write journal. Every file write Ward allows is recorded
// with its before and after contents, linked to its receipt and intent
// capsule, and can be reverted.
process.env.YOXALL_SILENCE_BETA_WARNING = '1';
import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync, readdirSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseWard } from '../dist/index.js';
import { evaluateWithLedger } from '../dist/ledger/index.js';
import { journalEntries, revertWrite } from '../dist/journal/index.js';
import { runJournal } from '../dist/journal/cli.js';
import { runIntent } from '../dist/intent/cli.js';

const M = {
  Write: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  Edit: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  Read: { capability: 'file_read', pathField: 'file_path', fsOp: 'read' },
  Delete: { capability: 'file_delete', pathField: 'file_path', fsOp: 'delete' },
  Bash: { capability: 'shell_exec', commandField: 'command' },
};

let root, ws, home;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'ward-journal-'));
  ws = join(root, 'ws'); home = join(root, 'home');
  mkdirSync(join(ws, 'src'), { recursive: true }); mkdirSync(join(ws, 'secrets'), { recursive: true }); mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({
    WEAVE_JOURNAL_DIR: join(home, 'journal'), WEAVE_LEDGER_DIR: join(home, 'ledger'),
    WEAVE_RECEIPT_DIR: join(home, 'receipts'), WEAVE_RECEIPT_KEY_FILE: join(home, 'receipt.pem'),
    WEAVE_JOURNAL_KEY_FILE: join(home, 'journal.key'),
    WEAVE_INTENT_TRUSTED_KEYS: join(home, 'trusted-intent-keys'), WEAVE_INTENT_KEY_FILE: join(home, 'intent-issuer.json'),
  })) process.env[k] = v;
  delete process.env.WEAVE_WARD_PATH;
});

const policyText = (extra = '') => `---
ward: "1.0"
agent: journal-test
---

## Filesystem

allow:
  - read: ${ws}/**
  - write: ${ws}/src/**
  - delete: ${ws}/src/**
deny:
  - write: ${ws}/secrets/**
default: deny

## Capabilities

default: allow

## Journal

enabled: true
${extra}`;
const policy = (extra) => { const t = policyText(extra); writeFileSync(join(ws, 'WARD.md'), t); return parseWard(t); };
const call = (p, tool, args, session = 's1') => evaluateWithLedger(p, tool, args, { mappings: M, cwd: ws, session, surface: 'claude-code' }).decision;
const entries = () => journalEntries('journal-test');
const quiet = () => { const lines = []; return { lines, out: { ok: (s) => lines.push(s), err: (s) => lines.push(s) } }; };
const f = (name) => join(ws, 'src', name);

describe('recording', () => {
  test('a write is recorded before it runs, and its after state is captured at the next call', () => {
    const p = policy();
    writeFileSync(f('a.txt'), 'hello\n');
    assert.equal(call(p, 'Edit', { file_path: f('a.txt') }), 'allow');
    writeFileSync(f('a.txt'), 'goodbye\n'); // the tool runs
    let [e] = entries();
    assert.equal(e.tool, 'Edit');
    assert.equal(e.path, f('a.txt'));
    assert.equal(e.before.exists, true);
    assert.equal(e.after, undefined, 'after is unknown until the next call');
    call(p, 'Read', { file_path: f('a.txt') }); // the next tool call
    [e] = entries();
    assert.equal(e.applied, true);
    assert.notEqual(e.before.hash, e.after.hash);
  });

  test('denied writes, reads and shell commands are not journaled', () => {
    const p = policy();
    assert.equal(call(p, 'Write', { file_path: join(ws, 'secrets', 'k') }), 'deny');
    call(p, 'Read', { file_path: f('a.txt') });
    call(p, 'Bash', { command: 'echo hi > src/x.txt' });
    assert.deepEqual(entries(), []);
  });

  test('a write that was never applied (e.g. rejected by a person) is marked so, and has nothing to revert', () => {
    const p = policy();
    writeFileSync(f('a.txt'), 'hello\n');
    call(p, 'Edit', { file_path: f('a.txt') });
    call(p, 'Read', { file_path: f('a.txt') }); // file unchanged
    const [e] = entries();
    assert.equal(e.applied, false);
    const r = revertWrite('journal-test', e.id);
    assert.equal(r.ok, false);
    assert.match(r.reason, /didn't change the file/);
  });

  test('each entry links to its signed receipt', () => {
    const p = policy();
    const withReceipts = parseWard(policyText() + '\n## Verification\n\nrequired: true\n');
    call(withReceipts, 'Write', { file_path: f('new.txt') });
    const log = readFileSync(join(home, 'receipts', 'journal-test.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((r) => r.type === 'receipt');
    assert.equal(entries()[0].receipt, log.at(-1).hash);
    void p;
  });

  test('each entry records the intent capsule in force', () => {
    runIntent(['keygen'], quiet().out, ws);
    runIntent(['issue', '--goal=Edit a.txt', `--read=src/**`, `--write=src/**`, '--ttl=1h'], quiet().out, ws);
    const capsule = JSON.parse(readFileSync(join(ws, '.weave', 'intent.json'), 'utf8')).id;
    const p = policy('\n## Intent\n\nrequired: true\n'.replace(/^/, ''));
    const withIntent = parseWard(policyText() + '\n## Intent\n\nrequired: true\n');
    assert.equal(call(withIntent, 'Write', { file_path: f('new.txt') }), 'allow');
    assert.equal(entries()[0].capsule, capsule);
    void p;
  });

  test('recording never changes a decision, even if the journal can\'t be written', { skip: process.getuid?.() === 0 && 'root' }, () => {
    const p = policy();
    mkdirSync(join(home, 'journal'), { recursive: true });
    chmodSync(join(home, 'journal'), 0o500);
    try {
      assert.equal(call(p, 'Write', { file_path: f('x.txt') }), 'allow');
      assert.equal(call(p, 'Write', { file_path: join(ws, 'secrets', 'k') }), 'deny');
    } finally { chmodSync(join(home, 'journal'), 0o700); }
  });

  test('without a ## Journal section, nothing is recorded', () => {
    const p = parseWard(policyText().replace('## Journal\n\nenabled: true', ''));
    call(p, 'Write', { file_path: f('x.txt') });
    assert.equal(existsSync(join(home, 'journal')), false);
  });
});

describe('reverting', () => {
  test('restores the exact earlier contents, and a created file is removed', () => {
    const p = policy();
    writeFileSync(f('a.txt'), 'hello\nworld\n');
    call(p, 'Edit', { file_path: f('a.txt') }); writeFileSync(f('a.txt'), 'goodbye\nworld\n');
    call(p, 'Write', { file_path: f('b.txt') }); writeFileSync(f('b.txt'), 'new file\n');
    call(p, 'Read', { file_path: f('a.txt') });
    const [a, b] = entries();
    assert.equal(revertWrite('journal-test', a.id).ok, true);
    assert.equal(readFileSync(f('a.txt'), 'utf8'), 'hello\nworld\n');
    assert.equal(revertWrite('journal-test', b.id).ok, true);
    assert.equal(existsSync(f('b.txt')), false);
    assert.match(revertWrite('journal-test', a.id).reason, /already reverted/);
  });

  test('a deleted file comes back', () => {
    const p = policy();
    writeFileSync(f('d.txt'), 'keep me\n');
    call(p, 'Delete', { file_path: f('d.txt') }); rmSync(f('d.txt'));
    call(p, 'Read', { file_path: f('a.txt') });
    assert.equal(revertWrite('journal-test', entries()[0].id).ok, true);
    assert.equal(readFileSync(f('d.txt'), 'utf8'), 'keep me\n');
  });

  test('refuses to overwrite a change made after the agent\'s write, unless forced', () => {
    const p = policy();
    writeFileSync(f('a.txt'), 'v1\n');
    call(p, 'Edit', { file_path: f('a.txt') }); writeFileSync(f('a.txt'), 'v2 by agent\n');
    call(p, 'Read', { file_path: f('a.txt') });
    writeFileSync(f('a.txt'), 'v3 by you\n'); // a person edits it afterwards
    const r = revertWrite('journal-test', entries()[0].id);
    assert.equal(r.ok, false);
    assert.match(r.reason, /changed since this write.*--force/);
    assert.equal(readFileSync(f('a.txt'), 'utf8'), 'v3 by you\n');
    assert.equal(revertWrite('journal-test', entries()[0].id, { force: true }).ok, true);
    assert.equal(readFileSync(f('a.txt'), 'utf8'), 'v1\n');
  });

  test('a whole session reverts newest first, back to where it started', () => {
    const p = policy();
    writeFileSync(f('a.txt'), 'start\n');
    for (const v of ['one', 'two', 'three']) { call(p, 'Edit', { file_path: f('a.txt') }); writeFileSync(f('a.txt'), `${v}\n`); }
    call(p, 'Write', { file_path: f('other.txt') }, 's2'); writeFileSync(f('other.txt'), 'other session\n');
    call(p, 'Read', { file_path: f('a.txt') });
    const { lines, out } = quiet();
    assert.equal(runJournal(['revert', '--session=s1'], out, ws), 0, lines.join('\n'));
    assert.equal(readFileSync(f('a.txt'), 'utf8'), 'start\n');
    assert.equal(readFileSync(f('other.txt'), 'utf8'), 'other session\n', 'another session is left alone');
  });

  test('a file too big to keep can\'t be reverted, and says so', () => {
    const p = policy('max_file_kb: 1\n');
    writeFileSync(f('big.txt'), 'x'.repeat(4096));
    call(p, 'Edit', { file_path: f('big.txt') }); writeFileSync(f('big.txt'), 'small\n');
    call(p, 'Read', { file_path: f('a.txt') });
    const r = revertWrite('journal-test', entries()[0].id);
    assert.equal(r.ok, false);
    assert.match(r.reason, /weren't kept/);
  });
});

describe('encryption with Yoxallismus', () => {
  test('stored contents are sealed, still revert, and a tampered object is refused', () => {
    const p = policy('encrypt: true\n');
    writeFileSync(f('a.txt'), 'SECRET-ISH CONTENT\n');
    call(p, 'Edit', { file_path: f('a.txt') }); writeFileSync(f('a.txt'), 'changed\n');
    call(p, 'Read', { file_path: f('a.txt') });
    const objects = join(home, 'journal', 'journal-test', 'objects');
    const files = readdirSync(objects);
    assert.ok(files.length && files.every((n) => n.endsWith('.sealed')));
    for (const n of files) assert.ok(!readFileSync(join(objects, n), 'utf8').includes('SECRET-ISH'), 'no plaintext on disk');
    const e = entries()[0];
    assert.equal(e.before.sealed, true);
    // Tamper with the before object, then revert: refused
    const before = join(objects, `${e.before.hash.slice(7)}.sealed`);
    const j = JSON.parse(readFileSync(before, 'utf8')); j.ct = j.ct.slice(0, -4) + 'AAAA';
    const original = readFileSync(before, 'utf8');
    writeFileSync(before, JSON.stringify(j));
    assert.throws(() => revertWrite('journal-test', e.id));
    writeFileSync(before, original);
    assert.equal(revertWrite('journal-test', e.id).ok, true);
    assert.equal(readFileSync(f('a.txt'), 'utf8'), 'SECRET-ISH CONTENT\n');
  });
});

describe('weave-ward journal', () => {
  test('history lists writes with their status; diff shows the change', () => {
    const p = policy();
    writeFileSync(f('a.txt'), 'hello from src\n');
    call(p, 'Edit', { file_path: f('a.txt') }); writeFileSync(f('a.txt'), 'goodbye from src\n');
    call(p, 'Write', { file_path: f('new.txt') }); writeFileSync(f('new.txt'), 'brand new\n');
    const h = quiet();
    assert.equal(runJournal([], h.out, ws), 0);
    assert.match(h.lines[0], /#1 .*Edit .*changed .*src\/a\.txt/);
    assert.match(h.lines[1], /#2 .*Write .*created .*src\/new\.txt/, 'pending writes are finalized by the CLI');
    const d = quiet();
    assert.equal(runJournal(['diff', '1'], d.out, ws), 0);
    const text = d.lines.join('\n');
    assert.match(text, /-hello from src/);
    assert.match(text, /\+goodbye from src/);
  });
});

describe('helpers for the dashboard (0.3.18)', () => {
  test('journalAgents, journalStatus and journalDiff', async () => {
    const { journalAgents, journalStatus, journalDiff, journalEncrypted } = await import('../dist/index.js');
    const p = policy();
    writeFileSync(f('a.txt'), 'one\n');
    call(p, 'Edit', { file_path: f('a.txt') }); writeFileSync(f('a.txt'), 'two\n');
    call(p, 'Edit', { file_path: f('a.txt') }); // not applied
    assert.deepEqual(journalAgents(), ['journal-test']);
    assert.equal(journalDiff('journal-test', 2).kind, 'pending');
    call(p, 'Read', { file_path: f('a.txt') });
    const [e1, e2] = entries();
    assert.equal(journalStatus(e1), 'changed');
    assert.equal(journalStatus(e2), 'not applied');
    const d = journalDiff('journal-test', 1, 'a.txt');
    assert.equal(d.kind, 'text');
    assert.match(d.diff, /-one\n\+two/);
    assert.equal(journalDiff('journal-test', 2).kind, 'unchanged');
    assert.equal(journalDiff('journal-test', 99), undefined);
    assert.equal(journalEncrypted('journal-test'), false);
  });
});
