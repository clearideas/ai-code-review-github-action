// Scoring for the evaluation harness. Pure functions — unit-tested in
// test/eval-score.test.mjs so the yardstick itself is trustworthy.

export const LINE_TOLERANCE = 3
const RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4, security: 4 }
export const severityRank = s => RANK[s] ?? -1
export const BLOCKING_DEFAULT = new Set(['high', 'critical', 'security'])

/** Does `issue` correspond to expectation `exp`? */
export function locate(issue, exp, tolerance = LINE_TOLERANCE) {
  if (!issue || issue.file !== exp.file) return 'miss'
  if (!Number.isInteger(issue.line)) return 'file-only'
  const [lo, hi] = exp.lines
  return issue.line >= lo - tolerance && issue.line <= hi + tolerance ? 'exact' : 'file-only'
}

/**
 * Score one run of one case.
 * @param {object} testCase  entry from cases.mjs
 * @param {object} run       { code, issues, errored }
 */
export function scoreRun(testCase, run) {
  const issues = run.issues || []
  const used = new Set()
  const expectations = testCase.expect.map(exp => {
    let best = null
    issues.forEach((iss, idx) => {
      if (used.has(idx)) return
      const where = locate(iss, exp)
      if (where === 'exact' && (!best || best.where !== 'exact')) best = { idx, where, issue: iss }
      else if (where === 'file-only' && !best) best = { idx, where, issue: iss }
    })
    if (best) used.add(best.idx)
    return {
      topic: exp.topic,
      found: best?.where === 'exact',
      fileOnly: best?.where === 'file-only',
      severity: best?.issue.severity ?? null,
      severityOk: best ? severityRank(best.issue.severity) >= severityRank(exp.minSeverity) : false,
    }
  })
  const extras = issues.filter((_, idx) => !used.has(idx))
  const blocked = run.code === 1 && !run.errored
  return {
    errored: !!run.errored,
    expectations,
    extras: extras.map(i => ({ file: i.file, line: i.line, severity: i.severity, title: i.title })),
    noisyExtras: extras.filter(i => severityRank(i.severity) >= severityRank('medium')).length,
    blocked,
    blockCorrect: !run.errored && blocked === testCase.shouldBlock,
  }
}

const findingKey = i => `${i.file}:${Number.isInteger(i.line) ? Math.floor(i.line / (LINE_TOLERANCE * 2)) : '-'}:${i.severity}`

/** Jaccard similarity of the finding sets across repeated runs (1 = identical every time). */
export function stability(runsIssues) {
  if (runsIssues.length < 2) return null
  const sets = runsIssues.map(issues => new Set((issues || []).map(findingKey)))
  const union = new Set(sets.flatMap(s => [...s]))
  if (union.size === 0) return 1
  const inter = [...union].filter(k => sets.every(s => s.has(k)))
  return inter.length / union.size
}

/** Aggregate scored runs ({ testCase, scores[], runsIssues[] }) into headline metrics. */
export function summarize(results) {
  let expected = 0, found = 0, fileOnly = 0, severityOk = 0
  let runs = 0, blockCorrect = 0, errored = 0, cleanRuns = 0, falseBlocks = 0, noisy = 0
  const stabilities = []
  for (const { testCase, scores, runsIssues } of results) {
    for (const s of scores) {
      runs++
      if (s.errored) { errored++; continue }
      if (s.blockCorrect) blockCorrect++
      noisy += s.noisyExtras
      if (testCase.kind === 'clean') {
        cleanRuns++
        if (s.blocked) falseBlocks++
      }
      for (const e of s.expectations) {
        expected++
        if (e.found) found++
        if (e.fileOnly) fileOnly++
        if (e.found && e.severityOk) severityOk++
      }
    }
    const st = stability(runsIssues)
    if (st !== null) stabilities.push(st)
  }
  const ratio = (a, b) => (b ? a / b : null)
  return {
    runs,
    errored,
    recall: ratio(found, expected),
    fileOnlyRate: ratio(fileOnly, expected),
    severityAdequacy: ratio(severityOk, found),
    blockAccuracy: ratio(blockCorrect, runs - errored),
    falseBlockRate: ratio(falseBlocks, cleanRuns),
    noisyFindingsPerRun: ratio(noisy, runs - errored),
    stability: stabilities.length ? stabilities.reduce((a, b) => a + b, 0) / stabilities.length : null,
  }
}
