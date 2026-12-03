// @weave_protocol/full is a bundle: these tests check that it installs, that
// every package it pulls in imports, and that no published Weave package is
// left out of it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const deps = Object.keys(pkg.dependencies);

test('the bundle exposes each re-exported package', async () => {
  const full = await import('../index.js');
  for (const name of ['mund', 'hord', 'domere', 'witan', 'hundredmen', 'tollere', 'langchain', 'api']) {
    assert.ok(full[name] && Object.keys(full[name]).length > 0, `${name} is re-exported and not empty`);
  }
});

test('every package in the bundle imports', async () => {
  for (const dep of deps) {
    const mod = await import(dep);
    assert.ok(mod && Object.keys(mod).length > 0, `${dep} imports and exports something`);
  }
});

// Published Weave packages that are not part of the bundle, and why
const NOT_BUNDLED = {
  full: 'the bundle itself',
  adversary: 'red-team engine, installed on its own',
  agentsecbench: 'benchmark, installed on its own',
  yoxallismus: 'experimental, unaudited cryptography',
};

test('no published Weave package is left out of the bundle', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/publish-all.yml', import.meta.url), 'utf8');
  const published = workflow.match(/ALL="([^"]*)"/)[1].split(/\s+/);
  const missing = published.filter((dir) => !(dir in NOT_BUNDLED) && !deps.includes(`@weave_protocol/${dir}`));
  assert.deepEqual(missing, [], `add these to full's dependencies, or to NOT_BUNDLED with a reason: ${missing.join(', ')}`);
});
