// Known issues — acceptance tests for the enhancements in docs/ENHANCEMENTS.md.
//
// Every test here asserts the DESIRED behaviour and currently FAILS against
// the unmodified action. `npm test` does not run this file. Run it with
// `npm run test:known-issues` (STRICT_KNOWN_ISSUES=1, failures are real) to see the
// backlog. Run directly with `node --test` and the tests are reported as TODO.
// When you implement an enhancement, its test should start passing: move it
// into github-mode.test.mjs / local-mode.test.mjs as a permanent regression test.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { runScenario, promptOf } from './helpers/run-action.mjs'
import { createRepo } from './helpers/git-repo.mjs'
import { addedFile, fileWithoutPatch, issue, openaiReview } from './helpers/fixtures.mjs'

const STRICT = process.env.STRICT_KNOWN_ISSUES === '1'
const known = (id, summary) => ({ todo: STRICT ? false : `${id} — ${summary}` })
const MARKER = '<!-- ai-code-review-bot -->'
const appFile = () => addedFile('src/app.js', ['const user = users.find(u => u.id === id)', 'return user.name'])
const paddedFile = (name, lines) => addedFile(name, Array.from({ length: lines }, (_, i) => `const v${i} = compute(${i}) // padding text`))

describe('P1 coverage and accuracy', { concurrency: 4 }, () => {
  test('ENH-06a mainstream languages are reviewed', known('ENH-06', 'Rust/Kotlin/PHP/C/C++/Swift/.mjs/.mts/Terraform silently skipped'), async () => {
    const names = ['src/lib.rs', 'app/Main.kt', 'web/index.php', 'core/engine.cpp', 'core/engine.h', 'ios/App.swift', 'src/util.mts', 'src/handler.mjs', 'infra/main.tf', 'scripts/run.ps1']
    const r = await runScenario({ files: names.map(n => addedFile(n, ['x'])), openai: [openaiReview()] })
    const prompt = promptOf(r.mock) || ''
    const missing = names.filter(n => !prompt.includes(`b/${n}`))
    assert.deepEqual(missing, [], `not reviewed: ${missing.join(', ')}`)
  })

  test('ENH-06b when nothing is reviewable, a stale bot comment is updated (not left showing old findings)', known('ENH-06', 'stale comment left in place'), async () => {
    const r = await runScenario({
      files: [addedFile('assets/logo.png', ['PNG'])],
      comments: [{ id: 3, body: `${MARKER}\n### 🤖 AI Code Review (HIGH)\nold findings\n${MARKER}`, user: { login: 'github-actions[bot]', type: 'Bot' } }],
      openai: [],
    })
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.ok(writes[0].path.endsWith('/3'))
    assert.doesNotMatch(writes[0].body, /old findings/)
  })

  test('ENH-06c include/exclude patterns are configurable', known('ENH-06', 'no include_patterns / exclude_patterns inputs'), async () => {
    const r = await runScenario(
      { files: [addedFile('src/app.js', ['x']), addedFile('src/generated/api.js', ['y']), addedFile('src/schema.graphql', ['type Q { a: Int }'])], openai: [openaiReview()] },
      { inputs: { include_patterns: '**/*.graphql', exclude_patterns: 'src/generated/**' } },
    )
    const prompt = promptOf(r.mock)
    assert.ok(prompt.includes('b/src/schema.graphql'))
    assert.ok(!prompt.includes('src/generated/api.js'))
    assert.ok(prompt.includes('b/src/app.js'))
  })

  test('ENH-07 max_review_files above 100 is honoured via pagination', known('ENH-07', 'listFiles is not paginated; hard cap at 100'), async () => {
    const files = Array.from({ length: 250 }, (_, i) => addedFile(`src/f${String(i).padStart(3, '0')}.js`, ['x']))
    const r = await runScenario({ files, openai: [openaiReview()] }, { inputs: { max_review_files: '250' } })
    const reviewed = (promptOf(r.mock).match(/^\+\+\+ b\//gm) || []).length
    assert.equal(reviewed, 250)
    assert.doesNotMatch(r.mock.commentWrites()[0].body, /Only the first/)
  })

  test('ENH-08a budget overflow skips to smaller files instead of dropping everything after', known('ENH-08', 'break instead of continue in formatUnifiedPatch'), async () => {
    const mids = ['a1', 'a2', 'a3'].map(n => paddedFile(`src/${n}.js`, 200))
    const r = await runScenario(
      { files: [...mids, addedFile('src/z-small.js', ['eval(req.query.code)'])], openai: [openaiReview()] },
      { inputs: { max_diff_chars: String(mids[0].patch.length * 2 + 500) } },
    )
    assert.ok(promptOf(r.mock).includes('eval(req.query.code)'), 'the small file fits the remaining budget and must be reviewed')
  })

  test('ENH-08b files GitHub returns without a patch are disclosed, not counted as reviewed', known('ENH-08', 'patch-less files silently dropped'), async () => {
    const r = await runScenario({ files: [appFile(), fileWithoutPatch('src/huge-generated.js')], openai: [openaiReview()] })
    assert.equal(r.report.diff_metadata.reviewedFiles, 1)
    assert.match(r.mock.commentWrites()[0].body, /huge-generated\.js/)
  })

  test('ENH-08c truncation notice reports the true original size', known('ENH-08', 'originalDiffChars is measured after capping'), async () => {
    const mids = ['a1', 'a2', 'a3'].map(n => paddedFile(`src/${n}.js`, 200))
    const total = mids.reduce((n, f) => n + f.patch.length, 0)
    const r = await runScenario({ files: mids, openai: [openaiReview()] }, { inputs: { max_diff_chars: String(mids[0].patch.length * 2 + 500) } })
    assert.ok(r.report.diff_metadata.originalDiffChars >= total, `originalDiffChars=${r.report.diff_metadata.originalDiffChars}, real total=${total}`)
  })

  test('ENH-08d the comment names the files that were not reviewed', known('ENH-08', 'only counts are reported'), async () => {
    const big = paddedFile('src/too-big.js', 800)
    const r = await runScenario({ files: [big, appFile()], openai: [openaiReview()] })
    assert.match(r.mock.commentWrites()[0].body, /too-big\.js/)
  })

  test('ENH-09 findings on files that are not in the diff do not block the PR', known('ENH-09', 'hallucinated file/line accepted as blocking'), async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiReview({ overall_risk: 'high', issues: [issue({ severity: 'high', file: 'src/does-not-exist.js', line: 999 })] })],
    })
    assert.equal(r.code, 0)
  })

  test('ENH-10 overall risk is never lower than the worst finding', known('ENH-10', 'header says LOW next to a HIGH finding'), async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview({ overall_risk: 'low', issues: [issue({ severity: 'high', line: 2 })] })] })
    const header = r.mock.commentWrites()[0].body.split('\n')[1]
    assert.doesNotMatch(header, /\(LOW\)/)
  })

  test('ENH-11 fail_on_severity accepts a comma-separated list instead of silently using the default', known('ENH-11', 'invalid value silently replaced with default policy'), async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview({ issues: [issue({ severity: 'high' })] })] },
      { inputs: { fail_on_severity: 'critical,security' } },
    )
    assert.equal(r.code, 0, 'high is not in the configured list, so it must not block')
  })

  test('ENH-13a system prompt is sent as `instructions`, separate from untrusted PR content', known('ENH-13', 'system and untrusted text share one input string'), async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] })
    const call = r.mock.openaiCalls()[0]
    assert.match(call.instructions || '', /high-confidence/)
    assert.doesNotMatch(JSON.stringify(call.input), /Flag only high-confidence issues/)
  })

  test('ENH-13b PR description is bounded', known('ENH-13', 'PR body is sent untruncated'), async () => {
    const r = await runScenario({ files: [appFile()], pr: { body: 'x'.repeat(300000) }, openai: [openaiReview()] })
    assert.ok(promptOf(r.mock).length < 200000, `prompt is ${promptOf(r.mock).length} chars`)
  })

  test('ENH-14 diff lines are annotated with new-file line numbers', known('ENH-14', 'model must count lines from hunk headers'), async () => {
    const r = await runScenario({ files: [addedFile('src/app.js', ['const first = 1', 'const second = 2'], { startLine: 120 })], openai: [openaiReview()] })
    assert.match(promptOf(r.mock), /\b121\b[^\n]*const second = 2/)
  })
})

describe('P1 usability', { concurrency: 4 }, () => {
  test('ENH-12 inline code renders; raw HTML and @mentions are neutralised', known('ENH-12', 'over-escaping + HTML/mention passthrough'), async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiReview({ summary: 'Use `arr.length - 1` here. cc @security-team <img src=x onerror=alert(1)>' })],
    })
    const body = r.mock.commentWrites()[0].body
    assert.ok(body.includes('`arr.length - 1`'), 'inline code must render')
    assert.ok(!body.includes('<img'), 'raw HTML from the model must not be injected')
    assert.doesNotMatch(body, /(^|[^`\w])@security-team/, 'model output must not ping people/teams')
  })

  test('ENH-15 results are exposed as step outputs and a job summary', known('ENH-15', 'no GITHUB_OUTPUT / GITHUB_STEP_SUMMARY'), async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview({ overall_risk: 'medium', issues: [issue({ severity: 'medium' })] })] })
    assert.match(r.githubOutput, /overall_risk/)
    assert.match(r.githubOutput, /issue_count/)
    assert.match(r.githubOutput, /report_path/)
    assert.match(r.stepSummary, /AI Code Review/)
  })

  test('ENH-16 blocking findings are emitted as workflow annotations on the file/line', known('ENH-16', 'no ::error file=… annotations'), async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview({ issues: [issue({ severity: 'high', file: 'src/app.js', line: 2 })] })] })
    assert.match(r.stdout, /::error file=src\/app\.js,line=2/)
  })

  test('ENH-18 local mode falls back to `main` when origin/main does not exist', known('ENH-18', 'hard-coded origin/main, raw stack trace'), async () => {
    const repo = createRepo({ changes: { 'src/a.js': 'x()\n' } })
    const r = await runScenario({ openai: [openaiReview()] }, { args: ['--local'], cwd: repo.root, env: { OPENAI_API_KEY: 'sk-test' } })
    assert.equal(r.code, 0, r.output)
    assert.ok(promptOf(r.mock).includes('src/a.js'))
  })

  test('ENH-19 report records token usage and the model that actually answered', known('ENH-19', 'usage/response model not captured'), async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] })
    assert.equal(r.report.usage?.total_tokens, 1200)
    assert.equal(r.report.response_model, 'gpt-mock')
  })

  test('ENH-20 "No issues found" is qualified when coverage was partial', known('ENH-20', 'clean verdict shown even when files were skipped'), async () => {
    const r = await runScenario({ files: [paddedFile('src/too-big.js', 800), appFile()], openai: [openaiReview()] })
    assert.doesNotMatch(r.mock.commentWrites()[0].body, /\*\*No issues found\.\*\* ✅/)
  })
})
