// Ward 0.3.14: quoted filesystem paths in WARD.md. Before, the quotes were
// kept as part of the path, so a quoted rule never matched, and a quoted
// deny rule was silently not enforced.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseWard, evaluateToolCall } from '../dist/index.js';

const M = { Read: { capability: 'file_read', pathField: 'file_path', fsOp: 'read' }, Write: { capability: 'file_write', pathField: 'file_path', fsOp: 'write' } };
const policy = (q) => parseWard(`---
ward: "1.0"
agent: quoted
---

## Filesystem

allow:
  - read: ${q}/repo/**${q}
  - write: ${q}/repo/out/**${q}
deny:
  - read: ${q}/repo/secrets/**${q}
default: deny
`);
const decide = (p, tool, file) => evaluateToolCall(p, tool, { file_path: file }, { mappings: M }).decision;

for (const [name, q] of [['unquoted', ''], ['double-quoted', '"'], ['single-quoted', "'"]]) {
  test(`${name} paths are enforced the same way`, () => {
    const p = policy(q);
    assert.deepEqual(p.filesystem.deny, [{ op: 'read', path: '/repo/secrets/**' }]);
    assert.equal(decide(p, 'Read', '/repo/secrets/key'), 'deny', 'the deny rule applies');
    assert.equal(decide(p, 'Read', '/repo/src/a.ts'), 'allow', 'the allow rule applies');
    assert.equal(decide(p, 'Write', '/repo/out/r.txt'), 'allow');
    assert.equal(decide(p, 'Write', '/repo/src/a.ts'), 'deny');
  });
}

test('only one pair of matching quotes is removed', () => {
  const p = parseWard(`---\nward: "1.0"\nagent: q\n---\n\n## Filesystem\n\ndeny:\n  - read: "/a/it's/**"\n  - read: "/b/**'\n`);
  assert.equal(p.filesystem.deny[0].path, "/a/it's/**");
  assert.equal(p.filesystem.deny[1].path, `"/b/**'`, 'mismatched quotes are left alone');
});
