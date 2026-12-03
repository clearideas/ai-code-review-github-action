// Tests for `--local` mode (npm run review:local): reviewing the current
// branch against a base ref from a developer machine, without GitHub.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { runScenario, promptOf, everythingSentToModel } from './helpers/run-action.mjs'
import { createRepo } from './helpers/git-repo.mjs'
import { issue, openaiReview } from './helpers/fixtures.mjs'

const localRun = (repo, openai, env = {}) =>
  runScenario({ openai }, { args: ['--local'], cwd: repo.root, env: { OPENAI_API_KEY: 'sk-test', BASE_REF: 'main', ...env } })

function jsonFromStdout(stdout) {
  const m = stdout.match(/AI_REVIEW_JSON_START\n([\s\S]*?)\nAI_REVIEW_JSON_END/)
  assert.ok(m, 'stdout should contain the JSON report between markers')
  return JSON.parse(m[1])
}

describe('local mode', { concurrency: 4 }, () => {
  test('reviews committed branch changes against BASE_REF and prints the JSON report', async () => {
    const repo = createRepo({
      base: { 'src/app.js': 'export const a = 1\n' },
      changes: { 'src/app.js': 'export const a = 1\nexport const b = a + 1\n' },
    })
    const r = await localRun(repo, [openaiReview({ summary: 'Local looks fine.' })])
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.modelCalls()[0].model, 'gpt-6-luna')
    const prompt = promptOf(r.mock)
    assert.match(prompt, /Local review for feature/)
    assert.match(prompt, /\+export const b = a \+ 1/)
    const json = jsonFromStdout(r.stdout)
    assert.equal(json.mode, 'local')
    assert.equal(json.parsed.summary, 'Local looks fine.')
    assert.ok(r.reportPath && r.reportPath.startsWith(repo.root), 'report is written to the repo root')
    assert.equal(r.mock.requests(q => q.path.startsWith('/repos/')).length, 0, 'local mode never calls GitHub')
  })

  test('exits 1 when a blocking finding is returned', async () => {
    const repo = createRepo({ changes: { 'src/db.js': 'db.query("SELECT * FROM t WHERE id=" + id)\n' } })
    const r = await localRun(repo, [openaiReview({ overall_risk: 'critical', issues: [issue({ severity: 'security', file: 'src/db.js', line: 1 })] })])
    assert.equal(r.code, 1)
    assert.equal(jsonFromStdout(r.stdout).parsed.issues[0].severity, 'security')
  })

  test('sensitive and non-code files are excluded locally as well', async () => {
    const repo = createRepo({ changes: { 'src/a.js': 'x()\n', '.env': 'SECRET=hunter2\n', 'img.png': 'PNG' } })
    const r = await localRun(repo, [openaiReview()])
    const sent = everythingSentToModel(r.mock)
    assert.ok(sent.includes('src/a.js'))
    assert.ok(!sent.includes('hunter2'))
    assert.ok(!sent.includes('img.png'))
  })

  test('a committed credential is redacted and reported with the right file and line (ENH-03c)', async () => {
    const repo = createRepo({
      base: { 'src/cfg.js': 'export const region = "eu-west-1"\n' },
      changes: { 'src/cfg.js': 'export const region = "eu-west-1"\nexport const key = "AKIAIOSFODNN7EXAMPLE"\n', 'README.md': '# demo\nupdated\n' },
    })
    const r = await localRun(repo, [openaiReview()])
    assert.equal(r.code, 1)
    assert.ok(!everythingSentToModel(r.mock).includes('AKIAIOSFODNN7EXAMPLE'))
    const json = jsonFromStdout(r.stdout)
    assert.deepEqual(json.redactions, [{ file: 'src/cfg.js', line: 2, kind: 'AWS_KEY' }])
    assert.equal(json.parsed.issues[0].severity, 'security')
  })

  test('no changes: exits 0 without calling OpenAI', async () => {
    const repo = createRepo()
    const r = await localRun(repo, [])
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.openaiCalls().length, 0)
    assert.equal(jsonFromStdout(r.stdout).parsed.issues.length, 0)
  })

  test('honours INPUT_* overrides such as fail_on_severity', async () => {
    const repo = createRepo({ changes: { 'src/a.js': 'x()\n' } })
    const r = await localRun(repo, [openaiReview({ issues: [issue({ severity: 'high', file: 'src/a.js', line: 1 })] })], { INPUT_FAIL_ON_SEVERITY: '["critical"]' })
    assert.equal(r.code, 0, r.output)
  })

  test('fails when OPENAI_API_KEY is missing', async () => {
    const repo = createRepo({ changes: { 'src/a.js': 'x()\n' } })
    const r = await localRun(repo, [], { OPENAI_API_KEY: undefined })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Missing openai_api_key/)
  })

  test('fails when BASE_REF does not exist', async () => {
    const repo = createRepo({ changes: { 'src/a.js': 'x()\n' } })
    const r = await localRun(repo, [], { BASE_REF: 'origin/does-not-exist' })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /AI review failed/)
  })
})
