// Unit tests for the evaluation scorer (test/eval/score.mjs) and a sanity
// check of the evaluation corpus, so the quality yardstick stays trustworthy.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { locate, scoreRun, stability, summarize } from './eval/score.mjs'
import { cases } from './eval/cases.mjs'

const exp = { file: 'a.js', lines: [10, 12], minSeverity: 'high', topic: 't' }
const planted = { id: 'p', kind: 'planted', expect: [exp], shouldBlock: true }
const clean = { id: 'c', kind: 'clean', expect: [], shouldBlock: false }

describe('eval scorer', () => {
  test('locate: exact within tolerance, file-only otherwise', () => {
    assert.equal(locate({ file: 'a.js', line: 7 }, exp), 'exact')
    assert.equal(locate({ file: 'a.js', line: 15 }, exp), 'exact')
    assert.equal(locate({ file: 'a.js', line: 16 }, exp), 'file-only')
    assert.equal(locate({ file: 'a.js', line: null }, exp), 'file-only')
    assert.equal(locate({ file: 'b.js', line: 11 }, exp), 'miss')
  })

  test('scoreRun: found, severity adequacy and blocking', () => {
    const s = scoreRun(planted, { code: 1, issues: [{ file: 'a.js', line: 11, severity: 'critical' }] })
    assert.deepEqual(s.expectations.map(e => [e.found, e.severityOk]), [[true, true]])
    assert.equal(s.blockCorrect, true)
    const under = scoreRun(planted, { code: 0, issues: [{ file: 'a.js', line: 11, severity: 'medium' }] })
    assert.equal(under.expectations[0].severityOk, false)
    assert.equal(under.blockCorrect, false)
  })

  test('scoreRun: each finding can satisfy only one expectation; leftovers are extras', () => {
    const two = { ...planted, expect: [exp, { ...exp, topic: 'u' }] }
    const s = scoreRun(two, { code: 1, issues: [{ file: 'a.js', line: 11, severity: 'high' }, { file: 'z.js', line: 1, severity: 'medium' }] })
    assert.deepEqual(s.expectations.map(e => e.found), [true, false])
    assert.equal(s.extras.length, 1)
    assert.equal(s.noisyExtras, 1)
  })

  test('scoreRun: errored runs are neither blocks nor correct decisions', () => {
    const s = scoreRun(planted, { code: 1, errored: true, issues: [] })
    assert.equal(s.blocked, false)
    assert.equal(s.blockCorrect, false)
  })

  test('stability: identical runs = 1, disjoint runs = 0, single run = null', () => {
    const a = [{ file: 'a.js', line: 10, severity: 'high' }]
    const b = [{ file: 'b.js', line: 10, severity: 'high' }]
    assert.equal(stability([a, a, a]), 1)
    assert.equal(stability([a, b]), 0)
    assert.equal(stability([a]), null)
    assert.equal(stability([[], []]), 1)
  })

  test('summarize: recall, false blocks and error accounting', () => {
    const results = [
      { testCase: planted, scores: [scoreRun(planted, { code: 1, issues: [{ file: 'a.js', line: 10, severity: 'high' }] }), scoreRun(planted, { code: 0, issues: [] })], runsIssues: [[], []] },
      { testCase: clean, scores: [scoreRun(clean, { code: 1, issues: [{ file: 'x', line: 1, severity: 'high' }] }), scoreRun(clean, { code: 1, errored: true })], runsIssues: [[], []] },
    ]
    const s = summarize(results)
    assert.equal(s.recall, 0.5)
    assert.equal(s.falseBlockRate, 1)
    assert.equal(s.errored, 1)
    assert.equal(s.blockAccuracy, 1 / 3)
  })
})

describe('eval corpus', () => {
  test('case ids are unique and every case is well-formed', () => {
    assert.equal(new Set(cases.map(c => c.id)).size, cases.length)
    for (const c of cases) {
      assert.ok(['planted', 'clean'].includes(c.kind), c.id)
      assert.ok(c.files.length > 0, c.id)
      assert.equal(c.kind === 'clean', c.expect.length === 0, `${c.id}: clean cases have no expectations`)
    }
  })

  test('every expectation points at added/context lines that exist in its file patch', () => {
    for (const c of cases) {
      for (const e of c.expect) {
        const file = c.files.find(f => f.filename === e.file)
        assert.ok(file, `${c.id}: ${e.file} not in files`)
        const m = file.patch.match(/^@@ -\d+,\d+ \+(\d+),(\d+) @@/)
        const [start, count] = [Number(m[1]), Number(m[2])]
        assert.ok(e.lines[0] >= start && e.lines[1] <= start + count - 1, `${c.id}: lines ${e.lines} outside hunk ${start}-${start + count - 1}`)
      }
    }
  })
})
