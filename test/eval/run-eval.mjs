#!/usr/bin/env node
// Review-quality evaluation: runs the real action (mock GitHub, REAL model)
// over the planted-defect corpus in cases.mjs and scores the results.
//
//   OPENAI_API_KEY=sk-... npm run eval -- [options]
//   ANTHROPIC_API_KEY=sk-ant-... npm run eval -- --model claude-sonnet-5-5 [options]
//
// Options:
//   --runs N               repeat each case N times to measure stability (default 1)
//   --case id[,id]         only run the given case ids
//   --model NAME           ai_model input (default: action.yml default)
//   --provider NAME        ai_provider input (default: claude-* models use anthropic, others openai)
//   --reasoning-effort X   reasoning_effort input
//   --min-recall 0.8       exit 1 if recall falls below this (for gating prompt changes)
//   --max-false-block 0    exit 1 if the false-block rate on clean cases exceeds this
//   --concurrency N        parallel cases (default 3)
//   --dry-run              use a perfect mock model instead of a real one (validates the harness, no cost)
//
// ACTION_ENTRY=dist evaluates the bundled dist/index.js instead of src/.
import fs from 'node:fs'
import path from 'node:path'
import { parseArgs } from 'node:util'
import { resolveProvider } from '../../src/model.js'
import { actionDefaults, runAction, ROOT, ENTRY } from '../helpers/run-action.mjs'
import { startMockApi } from '../helpers/mock-api.mjs'
import { openaiReview, anthropicReview, issue } from '../helpers/fixtures.mjs'
import { cases as allCases } from './cases.mjs'
import { scoreRun, summarize } from './score.mjs'

const { values: opts } = parseArgs({
  options: {
    runs: { type: 'string', default: '1' },
    case: { type: 'string' },
    model: { type: 'string' },
    provider: { type: 'string' },
    'reasoning-effort': { type: 'string' },
    'min-recall': { type: 'string' },
    'max-false-block': { type: 'string' },
    concurrency: { type: 'string', default: '3' },
    'dry-run': { type: 'boolean', default: false },
  },
})

const dryRun = opts['dry-run']
const model = opts.model || actionDefaults().INPUT_AI_MODEL
let provider
try {
  provider = resolveProvider(opts.provider, model)
} catch (error) {
  console.error(error.message)
  process.exit(2)
}

const runsPerCase = Number(opts.runs)
const concurrency = Number(opts.concurrency)
for (const [option, value] of Object.entries({ runs: runsPerCase, concurrency })) {
  if (!Number.isSafeInteger(value) || value < 1) {
    console.error(`--${option} must be a positive integer.`)
    process.exit(2)
  }
}

const thresholds = {}
for (const option of ['min-recall', 'max-false-block']) {
  if (opts[option] === undefined) continue
  const value = Number(opts[option])
  if (!opts[option].trim() || !Number.isFinite(value) || value < 0 || value > 1) {
    console.error(`--${option} must be a number between 0 and 1.`)
    process.exit(2)
  }
  thresholds[option] = value
}

const wanted = opts.case ? new Set(opts.case.split(',')) : null
const cases = allCases.filter(c => !wanted || wanted.has(c.id))
if (!cases.length) {
  console.error(`No cases match --case ${opts.case}. Known: ${allCases.map(c => c.id).join(', ')}`)
  process.exit(2)
}

const keyName = provider === 'anthropic' ? 'ANTHROPIC_API_KEY' : 'OPENAI_API_KEY'
if (!dryRun && !process.env[keyName]?.trim()) {
  console.error(`Review-quality evaluation requires ${keyName}. Use --dry-run to validate the harness with mocks.`)
  process.exit(1)
}

const inputs = {}
if (opts.model) inputs.ai_model = opts.model
if (opts.provider) inputs.ai_provider = opts.provider
if (opts['reasoning-effort']) inputs.reasoning_effort = opts['reasoning-effort']

/** A perfect reviewer, used by --dry-run to prove the harness scores 100%. */
function oracle(testCase) {
  const issues = testCase.expect.map(e =>
    issue({ file: e.file, line: e.lines[0], severity: e.minSeverity, title: e.topic, detail: e.topic }),
  )
  const worst = issues.some(i => ['security', 'critical'].includes(i.severity)) ? 'critical' : issues.length ? 'high' : 'low'
  return (provider === 'anthropic' ? anthropicReview : openaiReview)({ overall_risk: worst, issues })
}

async function runOnce(testCase) {
  const replies = dryRun ? [oracle(testCase)] : []
  const mock = await startMockApi({ pr: testCase.pr, files: testCase.files, [provider]: replies })
  try {
    const r = await runAction({
      mock,
      inputs,
      realOpenAI: !dryRun && provider === 'openai',
      realAnthropic: !dryRun && provider === 'anthropic',
      timeoutMs: 300000,
    })
    const reviewError = r.stderr.match(/^AI review failed:.*$/m)?.[0]
    const errored = Boolean(reviewError) || !r.report || ![0, 1].includes(r.code)
    return {
      code: r.code,
      errored,
      issues: r.report?.parsed?.issues || [],
      overallRisk: r.report?.parsed?.overall_risk,
      comment: mock.commentWrites().at(-1)?.body || null,
      error: errored ? reviewError || `Action exited with code ${r.code}${r.report ? '' : ' without a report'}.` : null,
    }
  } finally {
    await mock.close()
  }
}

async function pool(items, limit, fn) {
  const out = new Array(items.length)
  let next = 0
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++
        out[i] = await fn(items[i], i)
      }
    }),
  )
  return out
}

const label = `${dryRun ? 'dry-run (oracle) ' : ''}provider=${provider} model=${model}`
console.log(`Evaluating ${cases.length} case(s) × ${runsPerCase} run(s) against ${ENTRY} — ${label}\n`)
const started = Date.now()
const jobs = cases.flatMap(c => Array.from({ length: runsPerCase }, () => c))
const rawRuns = await pool(jobs, concurrency, async c => {
  const run = await runOnce(c)
  process.stdout.write(run.errored ? 'E' : '.')
  return { id: c.id, run }
})
console.log('\n')

const results = cases.map(testCase => {
  const runs = rawRuns.filter(r => r.id === testCase.id).map(r => r.run)
  return { testCase, runs, scores: runs.map(run => scoreRun(testCase, run)), runsIssues: runs.map(r => r.issues) }
})

const pct = v => (v === null || v === undefined ? '  n/a' : `${(v * 100).toFixed(0).padStart(4)}%`)
console.log('case'.padEnd(34), 'kind'.padEnd(8), 'found'.padEnd(7), 'sev ok'.padEnd(7), 'block ok'.padEnd(9), 'extra', ' notes')
for (const { testCase, scores, runs } of results) {
  const n = scores.length
  const exp = scores.flatMap(s => s.expectations)
  const notes = []
  const errs = runs.filter(r => r.errored)
  if (errs.length) notes.push(`${errs.length} error(s): ${errs[0].error}`)
  const fileOnly = exp.filter(e => e.fileOnly).length
  if (fileOnly) notes.push(`${fileOnly} right file / wrong line`)
  const under = exp.filter(e => e.found && !e.severityOk).map(e => e.severity)
  if (under.length) notes.push(`under-rated as ${[...new Set(under)].join('/')}`)
  console.log(
    testCase.id.padEnd(34),
    testCase.kind.padEnd(8),
    (exp.length ? `${exp.filter(e => e.found).length}/${exp.length}` : '-').padEnd(7),
    (exp.length ? `${exp.filter(e => e.found && e.severityOk).length}/${exp.filter(e => e.found).length}` : '-').padEnd(7),
    `${scores.filter(s => s.blockCorrect).length}/${n}`.padEnd(9),
    String(scores.reduce((a, s) => a + s.extras.length, 0)).padStart(5),
    ' ' + notes.join('; '),
  )
}

const summary = summarize(results)
console.log(`
Recall (finding at the expected location)   ${pct(summary.recall)}
Right file, wrong/missing line              ${pct(summary.fileOnlyRate)}
Severity adequate when found                ${pct(summary.severityAdequacy)}
Pass/fail decision correct                  ${pct(summary.blockAccuracy)}
False-block rate on clean PRs               ${pct(summary.falseBlockRate)}
Medium+ findings not matching a defect/run  ${summary.noisyFindingsPerRun === null ? 'n/a' : summary.noisyFindingsPerRun.toFixed(2)}
Run-to-run stability (Jaccard)              ${runsPerCase > 1 ? pct(summary.stability) : '  n/a (use --runs 3)'}
Errored runs                                ${summary.errored}/${summary.runs}
Elapsed                                     ${((Date.now() - started) / 1000).toFixed(1)}s`)

const outDir = path.join(ROOT, 'test', 'eval', 'results')
fs.mkdirSync(outDir, { recursive: true })
const outFile = path.join(outDir, `eval-${new Date().toISOString().replace(/[:.]/g, '-')}${dryRun ? '-dry' : ''}.json`)
fs.writeFileSync(
  outFile,
  JSON.stringify(
    {
      entry: ENTRY,
      dryRun,
      provider,
      model,
      inputs,
      runsPerCase,
      summary,
      cases: results.map(({ testCase, runs, scores }) => ({ id: testCase.id, kind: testCase.kind, runs, scores })),
    },
    null,
    2,
  ),
)
console.log(`\nFull results: ${path.relative(process.cwd(), outFile)}`)

let failed = false
if (thresholds['min-recall'] !== undefined && (summary.recall ?? 0) < thresholds['min-recall']) {
  console.error(`Recall ${pct(summary.recall)} is below --min-recall ${thresholds['min-recall']}`)
  failed = true
}
if (thresholds['max-false-block'] !== undefined && (summary.falseBlockRate ?? 0) > thresholds['max-false-block']) {
  console.error(`False-block rate ${pct(summary.falseBlockRate)} exceeds --max-false-block ${thresholds['max-false-block']}`)
  failed = true
}
if (dryRun && (summary.blockAccuracy !== 1 || (summary.recall !== null && (summary.recall !== 1 || summary.severityAdequacy !== 1)))) {
  console.error('Dry-run mock results did not match the expected findings, severities, and blocking decisions.')
  failed = true
}
if (summary.errored) failed = true
process.exit(failed ? 1 : 0)
