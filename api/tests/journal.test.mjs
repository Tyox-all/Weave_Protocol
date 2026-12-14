// API 1.7.0: Ward's write journal on the dashboard. Reading it, diffs, and a
// Revert action that another website must not be able to trigger.
process.env.YOXALL_SILENCE_BETA_WARNING = '1';
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseWard } from '@weave_protocol/ward';
import { evaluateWithLedger } from '@weave_protocol/ward/ledger';

const KEY = 'test-key-not-a-secret';
const M = { Edit: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' }, Read: { capability: 'file_read', pathField: 'file_path', fsOp: 'read' } };

/** A workspace where the agent "dash-test" edited src/a.txt (hello → goodbye) in session s1. */
function journalFixture() {
  const root = mkdtempSync(join(tmpdir(), 'api-journal-'));
  const ws = join(root, 'ws'); const journal = join(root, 'journal');
  mkdirSync(join(ws, 'src'), { recursive: true });
  const env = { WEAVE_JOURNAL_DIR: journal, WEAVE_LEDGER_DIR: join(root, 'ledger') };
  Object.assign(process.env, env);
  const p = parseWard(`---\nward: "1.0"\nagent: dash-test\n---\n\n## Filesystem\n\nallow:\n  - read: ${ws}/**\n  - write: ${ws}/src/**\ndefault: deny\n\n## Journal\n\nenabled: true\n`);
  const file = join(ws, 'src', 'a.txt');
  writeFileSync(file, 'hello\n');
  evaluateWithLedger(p, 'Edit', { file_path: file }, { mappings: M, cwd: ws, session: 's1' });
  writeFileSync(file, 'goodbye\n');
  evaluateWithLedger(p, 'Read', { file_path: file }, { mappings: M, cwd: ws, session: 's1' });
  return { file, env };
}

async function withServer(extraEnv, fn) {
  const port = 40000 + Math.floor(Math.random() * 20000);
  const child = spawn(process.execPath, ['dist/index.js'], {
    env: { PATH: process.env.PATH, WEAVE_PORT: String(port), ...extraEnv },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  await new Promise((resolve, reject) => {
    child.stdout.on('data', (d) => { out += d; if (out.includes('Weave Protocol API')) resolve(); });
    child.stderr.on('data', (d) => { out += d; });
    child.on('exit', (code) => reject(new Error(`exited ${code}: ${out}`)));
    setTimeout(() => reject(new Error(`timeout: ${out}`)), 10000);
  });
  const base = `http://127.0.0.1:${port}`;
  try { await fn(base); } finally { child.kill(); }
}

const revertJson = (base, body, headers = {}) => fetch(`${base}/api/v1/journal/dash-test/revert`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Weave-Action': 'revert', ...headers }, body: JSON.stringify(body),
});

describe('reading the journal', () => {
  test('lists writes with their status, and shows a diff', async () => {
    const { env } = journalFixture();
    await withServer({ ...env, WEAVE_API_KEY: KEY }, async (base) => {
      const h = { 'X-API-Key': KEY };
      const j = await (await fetch(`${base}/api/v1/journal`, { headers: h })).json();
      assert.equal(j.revert, true);
      const [agent] = j.agents;
      assert.equal(agent.agent, 'dash-test');
      assert.equal(agent.entries[0].status, 'changed');
      assert.equal(agent.entries[0].session, 's1');
      const d = await (await fetch(`${base}/api/v1/journal/dash-test/1/diff`, { headers: h })).json();
      assert.equal(d.kind, 'text');
      assert.match(d.diff, /-hello\n\+goodbye/);
    });
  });

  test('needs the API key when one is set', async () => {
    const { env } = journalFixture();
    await withServer({ ...env, WEAVE_API_KEY: KEY }, async (base) => {
      assert.equal((await fetch(`${base}/api/v1/journal`)).status, 401);
      assert.equal((await fetch(`${base}/api/v1/journal/dash-test/1/diff`)).status, 401);
    });
  });

  test('unknown agents and entries are 404, including path tricks', async () => {
    const { env } = journalFixture();
    await withServer(env, async (base) => {
      assert.equal((await fetch(`${base}/api/v1/journal/nobody/1/diff`)).status, 404);
      assert.equal((await fetch(`${base}/api/v1/journal/dash-test/99/diff`)).status, 404);
      assert.equal((await fetch(`${base}/api/v1/journal/..%2F..%2Fetc/1/diff`)).status, 404);
    });
  });

  test('the dashboard page has the journal panel', async () => {
    const { env } = journalFixture();
    await withServer(env, async (base) => {
      const html = await (await fetch(`${base}/dashboard`)).text();
      assert.match(html, /id="journal-panel"/);
      assert.match(html, /X-Weave-Action/);
    });
  });
});

describe('reverting from the dashboard', () => {
  test('a JSON request with X-Weave-Action reverts the write', async () => {
    const { env, file } = journalFixture();
    await withServer(env, async (base) => {
      const r = await revertJson(base, { ids: [1] });
      assert.equal(r.status, 200);
      assert.equal((await r.json()).reverted, 1);
      assert.equal(readFileSync(file, 'utf8'), 'hello\n');
      const again = await revertJson(base, { ids: [1] });
      assert.equal(again.status, 409, 'already reverted');
    });
  });

  test('a whole session reverts', async () => {
    const { env, file } = journalFixture();
    await withServer(env, async (base) => {
      const r = await revertJson(base, { session: 's1' });
      assert.equal(r.status, 200);
      assert.equal(readFileSync(file, 'utf8'), 'hello\n');
    });
  });

  // With no API key set (the weakest setup), another website must still not be
  // able to make the browser revert files on this machine.
  describe('another website cannot trigger it, even with no API key', () => {
    test('a cross-site form post is refused', async () => {
      const { env, file } = journalFixture();
      await withServer(env, async (base) => {
        const r = await fetch(`${base}/api/v1/journal/dash-test/revert`, {
          method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://evil.example' }, body: 'ids%5B%5D=1',
        });
        assert.equal(r.status, 400);
        assert.equal(readFileSync(file, 'utf8'), 'goodbye\n');
      });
    });

    test('JSON without the X-Weave-Action header is refused', async () => {
      const { env, file } = journalFixture();
      await withServer(env, async (base) => {
        const r = await fetch(`${base}/api/v1/journal/dash-test/revert`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"ids":[1]}' });
        assert.equal(r.status, 400);
        assert.equal(readFileSync(file, 'utf8'), 'goodbye\n');
      });
    });

    test('a request from another origin is refused, even with the header', async () => {
      const { env, file } = journalFixture();
      await withServer(env, async (base) => {
        const r = await revertJson(base, { ids: [1] }, { Origin: 'https://evil.example' });
        assert.equal(r.status, 403);
        assert.equal(readFileSync(file, 'utf8'), 'goodbye\n');
      });
    });

    test('the CORS preflight a cross-site fetch needs gets no permission', async () => {
      const { env } = journalFixture();
      await withServer(env, async (base) => {
        const r = await fetch(`${base}/api/v1/journal/dash-test/revert`, {
          method: 'OPTIONS', headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'x-weave-action,content-type' },
        });
        assert.equal(r.headers.get('access-control-allow-origin'), null);
      });
    });

    test('a request addressed to another host name (DNS rebinding) is refused', async () => {
      const { env, file } = journalFixture();
      await withServer(env, async (base) => {
        // fetch() drops a Host header, so send it with http.request
        const { request } = await import('node:http');
        const u = new URL(base);
        const status = await new Promise((resolve, reject) => {
          const req = request({ host: u.hostname, port: u.port, path: '/api/v1/journal/dash-test/revert', method: 'POST',
            headers: { Host: 'evil.example', 'Content-Type': 'application/json', 'X-Weave-Action': 'revert' } }, (res) => { res.resume(); resolve(res.statusCode); });
          req.on('error', reject);
          req.end(JSON.stringify({ ids: [1] }));
        });
        assert.equal(status, 421);
        assert.equal(readFileSync(file, 'utf8'), 'goodbye\n');
      });
    });
  });

  test('the dashboard\'s own origin is accepted', async () => {
    const { env, file } = journalFixture();
    await withServer(env, async (base) => {
      const r = await revertJson(base, { ids: [1] }, { Origin: base });
      assert.equal(r.status, 200);
      assert.equal(readFileSync(file, 'utf8'), 'hello\n');
    });
  });

  test('WEAVE_JOURNAL_REVERT=0 turns revert off', async () => {
    const { env, file } = journalFixture();
    await withServer({ ...env, WEAVE_JOURNAL_REVERT: '0' }, async (base) => {
      assert.equal((await revertJson(base, { ids: [1] })).status, 403);
      assert.equal(readFileSync(file, 'utf8'), 'goodbye\n');
      const j = await (await fetch(`${base}/api/v1/journal`)).json();
      assert.equal(j.revert, false);
    });
  });

  test('with an API key set, revert needs it too', async () => {
    const { env, file } = journalFixture();
    await withServer({ ...env, WEAVE_API_KEY: KEY }, async (base) => {
      assert.equal((await revertJson(base, { ids: [1] })).status, 401);
      assert.equal((await revertJson(base, { ids: [1] }, { 'X-API-Key': KEY })).status, 200);
      assert.equal(readFileSync(file, 'utf8'), 'hello\n');
      void existsSync;
    });
  });
});
