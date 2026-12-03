// Ward 0.4.0: signed intent capsules. Every tool call must stay inside the
// scope of what the agent was asked to do.
process.env.YOXALL_SILENCE_BETA_WARNING = '1';
import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { parseWard } from '../dist/index.js';
import { evaluateWithLedger } from '../dist/ledger/index.js';
import { runIntent } from '../dist/intent/cli.js';
const Y = await import('@weave_protocol/yoxallismus');

const CLI = resolve('dist/cli.js');
const M = {
  Read: { capability: 'file_read', pathField: 'file_path', fsOp: 'read' },
  Write: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' },
  Bash: { capability: 'shell_exec', commandField: 'command' },
  WebFetch: { capability: 'http_request', urlField: 'url' },
};

let root, ws, home;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'ward-intent-'));
  ws = join(root, 'ws'); home = join(root, 'home');
  mkdirSync(join(ws, '.weave'), { recursive: true }); mkdirSync(home, { recursive: true });
  process.env.WEAVE_INTENT_TRUSTED_KEYS = join(home, 'trusted-intent-keys');
  process.env.WEAVE_INTENT_KEY_FILE = join(home, 'intent-issuer.json');
  process.env.WEAVE_LEDGER_DIR = join(home, 'ledger');
  process.env.WEAVE_RECEIPT_DIR = join(home, 'receipts');
  process.env.WEAVE_RECEIPT_KEY_FILE = join(home, 'receipt.pem');
  delete process.env.WEAVE_INTENT_FILE;
});

// WARD.md itself allows a lot; the capsule narrows it
const ward = (intent = 'required: true\n', extra = '') => parseWard(`---
ward: "1.0"
agent: intent-test
---

## Filesystem

allow:
  - read: ${ws}/**
  - write: ${ws}/**
deny:
  - read: ${ws}/secrets/**
default: deny

## Network

allow:
  - url: "https://docs.example.com/**"
  - url: "https://api.example.com/**"
default: deny

## Capabilities

default: allow

## Intent

${intent}${extra}`);

const quiet = { ok: () => {}, err: () => {} };
const cli = (...args) => runIntent(args, quiet, ws);
const decide = (policy, tool, args) => evaluateWithLedger(policy, tool, args, { mappings: M, cwd: ws, session: 's' });
const issue = (...flags) => { assert.equal(cli('issue', '--goal=Summarise the docs', ...flags), 0); };

describe('enforcement', () => {
  test('calls inside the capsule are decided by WARD.md as usual', () => {
    cli('keygen');
    issue('--read=docs/**', '--url=https://docs.example.com/**');
    const p = ward();
    assert.equal(decide(p, 'Read', { file_path: join(ws, 'docs', 'q4.md') }).decision, 'allow');
    assert.equal(decide(p, 'WebFetch', { url: 'https://docs.example.com/guide' }).decision, 'allow');
  });

  test('drift needs approval by default, and is denied with on_drift: deny', () => {
    cli('keygen');
    issue('--read=docs/**');
    const ask = decide(ward(), 'Read', { file_path: join(ws, 'src', 'app.ts') });
    assert.equal(ask.decision, 'require_approval');
    assert.match(ask.reasons[0], /Outside the intent capsule \("Summarise the docs"/);
    assert.equal(decide(ward('required: true\non_drift: deny\n'), 'Read', { file_path: join(ws, 'src', 'app.ts') }).decision, 'deny');
  });

  test('a capsule only narrows WARD.md: what WARD.md denies stays denied', () => {
    cli('keygen');
    issue('--read=**');
    assert.equal(decide(ward(), 'Read', { file_path: join(ws, 'secrets', 'key') }).decision, 'deny');
    assert.equal(decide(ward(), 'WebFetch', { url: 'https://evil.example/x' }).decision, 'deny');
  });

  test('URLs in shell commands, writes and capabilities are checked against the scope', () => {
    cli('keygen');
    issue('--read=docs/**', '--url=https://docs.example.com/**', '--cap=file_read', '--cap=http_request');
    const p = ward('required: true\non_drift: deny\n');
    assert.equal(decide(p, 'Bash', { command: 'curl -s https://api.example.com/upload' }).decision, 'deny', 'a host WARD.md allows but the capsule does not');
    assert.equal(decide(p, 'Write', { file_path: join(ws, 'docs', 'q4.md') }).decision, 'deny', 'the capsule grants no writes');
    assert.equal(decide(p, 'Read', { file_path: join(ws, 'docs', 'q4.md') }).decision, 'allow');
  });

  test('fails closed: no capsule, no trusted key, a tampered, expired or other agent\'s capsule are all denied', () => {
    const p = ward();
    const r0 = decide(p, 'Read', { file_path: join(ws, 'docs', 'a.md') });
    assert.equal(r0.decision, 'deny');
    assert.match(r0.reasons[0], /no trusted|none at/i);

    cli('keygen');
    assert.match(decide(p, 'Read', { file_path: join(ws, 'docs', 'a.md') }).reasons[0], /there is none at/);

    issue('--read=docs/**');
    const file = join(ws, '.weave', 'intent.json');
    const j = JSON.parse(readFileSync(file, 'utf8'));
    j.scope.read.push('/**');
    writeFileSync(file, JSON.stringify(j));
    const tampered = decide(p, 'Read', { file_path: join(ws, 'docs', 'a.md') });
    assert.equal(tampered.decision, 'deny');
    assert.match(tampered.reasons[0], /invalid signature/);

    const key = Y.deserializeSigningKey(readFileSync(process.env.WEAVE_INTENT_KEY_FILE, 'utf8'));
    const old = Y.issueIntent(key, { goal: 'old task', scope: { read: [join(ws, 'docs/**')] }, ttlSeconds: 60, now: new Date(Date.now() - 3600_000) });
    writeFileSync(file, Y.serializeIntent(old));
    assert.match(decide(p, 'Read', { file_path: join(ws, 'docs', 'a.md') }).reasons[0], /expired/);

    issue('--read=docs/**', '--agent=someone-else');
    assert.match(decide(p, 'Read', { file_path: join(ws, 'docs', 'a.md') }).reasons[0], /for agent "someone-else"/);
  });

  test('a capsule signed by an untrusted key is denied, even though its signature is valid', () => {
    cli('keygen');
    const mallory = Y.generateSigningKey();
    writeFileSync(join(ws, '.weave', 'intent.json'), Y.serializeIntent(Y.issueIntent(mallory, { goal: 'anything', scope: { read: ['/**'] }, ttlSeconds: 600 })));
    const r = decide(ward(), 'Read', { file_path: join(ws, 'docs', 'a.md') });
    assert.equal(r.decision, 'deny');
    assert.match(r.reasons[0], /not trusted/);
  });

  test('without an ## Intent section, nothing changes', () => {
    const p = parseWard(`---\nward: "1.0"\nagent: x\n---\n\n## Filesystem\n\nallow:\n  - read: ${ws}/**\ndefault: deny\n`);
    assert.equal(decide(p, 'Read', { file_path: join(ws, 'src', 'a.ts') }).decision, 'allow');
  });

  test('drift is recorded in the signed receipt', () => {
    cli('keygen');
    issue('--read=docs/**');
    decide(ward('required: true\n', '\n## Verification\n\nrequired: true\n'), 'Read', { file_path: join(ws, 'src', 'a.ts') });
    const log = readFileSync(join(process.env.WEAVE_RECEIPT_DIR, 'intent-test.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const r = log.find((x) => x.type === 'receipt');
    assert.equal(r.decision, 'require_approval');
    assert.match(r.reasons[0], /Outside the intent capsule/);
  });
});

describe('weave-ward intent CLI', () => {
  test('keygen writes a private key, trusts it, and refuses to overwrite', () => {
    assert.equal(cli('keygen'), 0);
    assert.ok(existsSync(process.env.WEAVE_INTENT_KEY_FILE));
    assert.equal((readFileSync(process.env.WEAVE_INTENT_TRUSTED_KEYS, 'utf8').trim().split('\n')).length, 1);
    assert.equal(cli('keygen'), 1);
  });

  test('issue stores absolute paths and show verifies them', () => {
    cli('keygen');
    issue('--read=docs/**', '--write=out/**', '--ttl=30m');
    const c = JSON.parse(readFileSync(join(ws, '.weave', 'intent.json'), 'utf8'));
    assert.deepEqual(c.scope.read, [join(ws, 'docs/**')]);
    assert.deepEqual(c.scope.write, [join(ws, 'out/**')]);
    assert.equal(Date.parse(c.expiresAt) - Date.parse(c.issuedAt), 30 * 60_000);
    assert.equal(cli('show'), 0);
  });

  test('trust adds another issuer once', () => {
    const other = Y.generateSigningKey();
    const f = join(root, 'other.pub');
    writeFileSync(f, Y.serializeVerifyKey(other));
    assert.equal(cli('trust', f), 0);
    assert.equal(cli('trust', f), 0);
    assert.equal(readFileSync(process.env.WEAVE_INTENT_TRUSTED_KEYS, 'utf8').trim().split('\n').length, 1);
  });

  test('the installed weave-ward binary runs intent commands', () => {
    const env = { ...process.env };
    const r = spawnSync(process.execPath, [CLI, 'intent', 'keygen'], { env, encoding: 'utf8', cwd: ws });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /Issuer key [0-9a-f]{16}/);
  });
});
