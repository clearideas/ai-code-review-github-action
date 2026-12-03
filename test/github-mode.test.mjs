// Regression tests for the action in GitHub (pull request) mode.
//
// These pin down the behaviour the action gets RIGHT today, so that the
// enhancements listed in docs/ENHANCEMENTS.md can be implemented safely.
// They drive the real entry point (src/review.js, or dist/index.js with
// ACTION_ENTRY=dist) against mocked GitHub and OpenAI APIs.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { runScenario, promptOf, everythingSentToModel } from './helpers/run-action.mjs'
import {
  addedFile,
  modifiedFile,
  issue,
  review,
  openaiReview,
  openaiText,
  openaiError,
  responsesBody,
} from './helpers/fixtures.mjs'

const MARKER = '<!-- ai-code-review-bot -->'
const appFile = () => addedFile('src/app.js', ['const user = users.find(u => u.id === id)', 'return user.name'])

describe('happy path', { concurrency: 4 }, () => {
  test('clean review: posts one marker comment and exits 0', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview({ summary: 'All good.' })] })
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.modelCalls()[0].model, 'gpt-6-luna')
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].method, 'POST')
    assert.ok(writes[0].body.startsWith(MARKER))
    assert.match(writes[0].body, /No issues found/)
    assert.match(r.output, /AI review passed \(no blocking issues\)/)
  })

  test('findings are rendered with severity, file and line', async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiReview({ overall_risk: 'medium', issues: [issue({ severity: 'medium', title: 'Missing guard', line: 2 })] })],
    })
    assert.equal(r.code, 0, 'medium is not a blocking severity by default')
    const body = r.mock.commentWrites()[0].body
    assert.match(body, /Findings \(1\)/)
    assert.match(body, /\[MEDIUM\] Missing guard/)
    assert.match(body, /`src\/app\.js:2`/)
    assert.match(body, /\*\*Suggestion:\*\*/)
  })

  test('writes an audit report with raw response, parsed review, model and coverage metadata', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview({ issues: [issue({ severity: 'low' })] })] },
      { inputs: { ai_model: 'gpt-test-model' } },
    )
    assert.equal(r.code, 0, r.output)
    assert.ok(r.report, 'report file should exist in GITHUB_WORKSPACE')
    assert.equal(r.report.mode, 'github-action')
    assert.equal(r.report.model, 'gpt-test-model')
    assert.equal(r.report.parsed.issues.length, 1)
    assert.equal(typeof r.report.raw_response, 'string')
    assert.equal(r.report.diff_metadata.reviewedFiles, 1)
    assert.ok(!Number.isNaN(Date.parse(r.report.timestamp)))
  })
})

describe('OpenAI request', { concurrency: 4 }, () => {
  test('sends configured model, limits, reasoning effort, store:false and a strict JSON schema', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview()] },
      { inputs: { ai_model: 'gpt-x', max_output_tokens: '1234', reasoning_effort: 'high' } },
    )
    assert.equal(r.code, 0, r.output)
    const [call] = r.mock.openaiCalls()
    assert.equal(call.model, 'gpt-x')
    assert.equal(call.max_output_tokens, 1234)
    assert.deepEqual(call.reasoning, { effort: 'high' })
    assert.equal(call.store, false)
    assert.equal(call.text.format.type, 'json_schema')
    assert.equal(call.text.format.strict, true)
    assert.deepEqual(call.text.format.schema.required, ['summary', 'overall_risk', 'issues'])
  })

  test('invalid reasoning_effort falls back to medium', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] }, { inputs: { reasoning_effort: 'turbo' } })
    assert.equal(r.code, 0, r.output)
    assert.deepEqual(r.mock.openaiCalls()[0].reasoning, { effort: 'medium' })
  })

  test('prompt contains PR title, description, the diff and repo-specific instructions', async () => {
    const r = await runScenario(
      { files: [appFile()], pr: { title: 'Add user lookup', body: 'Adds a lookup helper.' }, openai: [openaiReview()] },
      { inputs: { review_instructions: 'Controllers receive validated input.' } },
    )
    const prompt = promptOf(r.mock)
    assert.match(prompt, /Pull Request Title: Add user lookup/)
    assert.match(prompt, /Adds a lookup helper\./)
    assert.match(prompt, /\+\+\+ b\/src\/app\.js/)
    assert.match(prompt, /return user\.name/)
    assert.match(prompt, /Repository-specific review instructions:\nControllers receive validated input\./)
  })

  test('review_instructions are truncated to max_review_instructions_chars', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview()] },
      { inputs: { review_instructions: 'RULE '.repeat(1000), max_review_instructions_chars: '50' } },
    )
    const prompt = promptOf(r.mock)
    const section = prompt.split('Repository-specific review instructions:\n')[1]
    assert.ok(section.startsWith('RULE '.repeat(10).slice(0, 50)))
    assert.ok(!section.includes('RULE '.repeat(20)))
  })

  test('retries without an option the model rejects, keeping everything else (ENH-02)', async () => {
    const r = await runScenario(
      {
        files: [appFile()],
        openai: [
          openaiError(400, "Unsupported parameter: 'temperature' is not supported with this model.", { param: 'temperature', code: 'unsupported_parameter' }),
          openaiReview(),
        ],
      },
      { inputs: { reasoning_effort: 'high', max_output_tokens: '3000' } },
    )
    assert.equal(r.code, 0, r.output)
    const calls = r.mock.openaiCalls()
    assert.equal(calls.length, 2)
    assert.equal(calls[1].temperature, undefined)
    assert.equal(calls[1].store, false, 'store:false is a privacy setting and must never be dropped silently')
    assert.equal(calls[1].max_output_tokens, 3000)
    assert.deepEqual(calls[1].reasoning, { effort: 'high' })
    assert.ok(calls[1].text, 'structured output format must be kept on retry')
    assert.deepEqual(r.report.model_options.removed_by_compatibility_retry, ['temperature'])
  })

  test('removes rejected options one at a time (ENH-02)', async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [
        openaiError(400, "Unsupported parameter: 'temperature' is not supported with this model.", { param: 'temperature' }),
        openaiError(400, "Unsupported parameter: 'reasoning.effort' is not supported with this model.", { param: 'reasoning.effort' }),
        openaiReview(),
      ],
    })
    assert.equal(r.code, 0, r.output)
    const calls = r.mock.openaiCalls()
    assert.equal(calls.length, 3)
    assert.equal(calls[2].temperature, undefined)
    assert.equal(calls[2].reasoning, undefined)
    assert.equal(calls[2].max_output_tokens, 6000)
  })

  test('falls back to the error message when the API does not name the parameter (ENH-02)', async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiError(400, "Unknown parameter: 'max_output_tokens'."), openaiReview()],
    })
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.openaiCalls()[1].max_output_tokens, undefined)
  })

  test('refuses to continue if the model rejects store:false (ENH-02)', async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiError(400, "Unsupported parameter: 'store' is not supported with this model.", { param: 'store' }), openaiReview()],
    })
    assert.equal(r.code, 1)
    assert.equal(r.mock.openaiCalls().length, 1)
    assert.match(r.output, /retained by the provider/)
  })

  test('errors that are not about an optional parameter are not retried', async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiError(400, "Invalid parameter: 'text.format' of type 'json_schema' is not supported with this model.", { param: 'text.format' }), openaiReview()],
    })
    assert.equal(r.code, 1)
    assert.equal(r.mock.openaiCalls().length, 1)
  })
})

describe('failure policy (fail_on_severity)', { concurrency: 4 }, () => {
  for (const severity of ['high', 'critical', 'security']) {
    test(`default policy blocks on ${severity}`, async () => {
      const r = await runScenario({ files: [appFile()], openai: [openaiReview({ issues: [issue({ severity })] })] })
      assert.equal(r.code, 1)
      assert.match(r.output, /AI review found blocking issues/)
      assert.equal(r.mock.commentWrites().length, 1, 'comment is still posted before failing')
    })
  }

  for (const severity of ['info', 'low', 'medium']) {
    test(`default policy does not block on ${severity}`, async () => {
      const r = await runScenario({ files: [appFile()], openai: [openaiReview({ issues: [issue({ severity })] })] })
      assert.equal(r.code, 0, r.output)
    })
  }

  test('custom policy ["critical"] lets high findings through', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview({ issues: [issue({ severity: 'high' })] })] },
      { inputs: { fail_on_severity: '["critical"]' } },
    )
    assert.equal(r.code, 0, r.output)
  })

  test('empty policy [] never blocks', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview({ issues: [issue({ severity: 'security' })] })] },
      { inputs: { fail_on_severity: '[]' } },
    )
    assert.equal(r.code, 0, r.output)
  })

  test('custom policy ["medium"] blocks on medium', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview({ issues: [issue({ severity: 'medium' })] })] },
      { inputs: { fail_on_severity: '["medium"]' } },
    )
    assert.equal(r.code, 1)
  })
})

describe('PR comment lifecycle', { concurrency: 4 }, () => {
  test('updates the existing bot comment instead of creating a new one', async () => {
    const r = await runScenario({
      files: [appFile()],
      comments: [
        { id: 5, body: 'Looks good to me', user: { login: 'alice', type: 'User' } },
        { id: 7, body: `${MARKER}\nAnother app's comment`, user: { login: 'other[bot]', type: 'Bot' } },
        { id: 6, body: `${MARKER}\nold review\n${MARKER}`, user: { login: 'github-actions[bot]', type: 'Bot' } },
      ],
      openai: [openaiReview({ summary: 'Fresh review.' })],
    })
    assert.equal(r.code, 0, r.output)
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].method, 'PATCH')
    assert.match(writes[0].path, /\/comments\/6$/)
    assert.match(writes[0].body, /Fresh review/)
  })

  test('never edits a human comment that quotes the marker (ENH-05)', async () => {
    const r = await runScenario({
      files: [appFile()],
      comments: [{ id: 77, body: `quoting the bot: ${MARKER}`, user: { login: 'alice', type: 'User' } }],
      openai: [openaiReview()],
    })
    assert.equal(r.code, 0, r.output)
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].method, 'POST', 'a new bot comment is created instead')
  })

  test('updates the existing review written by the authenticated user token', async () => {
    const r = await runScenario({
      files: [appFile()],
      githubUser: { login: 'review-account' },
      comments: [
        { id: 7, body: `${MARKER}\nReview from another token`, user: { login: 'github-actions[bot]', type: 'Bot' } },
        { id: 8, body: `${MARKER}\nEarlier review\n${MARKER}`, user: { login: 'review-account', type: 'User' } },
      ],
      openai: [openaiReview()],
    })
    assert.equal(r.code, 0, r.output)
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].method, 'PATCH')
    assert.match(writes[0].path, /\/comments\/8$/)
  })

  test('finds the bot comment beyond the first page of comments', async () => {
    const chatter = Array.from({ length: 150 }, (_, i) => ({ id: i + 1, body: `comment ${i}`, user: { login: 'bob', type: 'User' } }))
    const r = await runScenario({
      files: [appFile()],
      comments: [...chatter, { id: 500, body: `${MARKER}\nold\n${MARKER}`, user: { login: 'github-actions[bot]', type: 'Bot' } }],
      openai: [openaiReview()],
    })
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.match(writes[0].path, /\/comments\/500$/)
  })

  test('very long reviews are truncated below GitHub\'s 65,536-char comment limit', async () => {
    const issues = Array.from({ length: 60 }, (_, i) => issue({ severity: 'low', title: `Finding ${i}`, detail: 'x'.repeat(1500) }))
    const r = await runScenario({ files: [appFile()], openai: [openaiReview({ issues })] })
    const body = r.mock.commentWrites()[0].body
    assert.ok(body.length <= 65536, `comment length ${body.length}`)
    assert.match(body, /Comment truncated for size/)
  })
})

describe('file selection', { concurrency: 4 }, () => {
  test('sensitive files, lockfiles and build output are never sent to the model', async () => {
    const r = await runScenario({
      files: [
        appFile(),
        addedFile('.env', ['DB_PASSWORD=hunter2']),
        addedFile('config/.env.production', ['API_KEY=abc']),
        addedFile('secrets/prod.json', ['{"token":"abc"}']),
        addedFile('certs/server.pem', ['cert']),
        addedFile('deploy/id_rsa', ['key']),
        addedFile('package-lock.json', ['{}']),
        addedFile('yarn.lock', ['x']),
        addedFile('dist/index.js', ['bundled()']),
        addedFile('node_modules/lib/index.js', ['lib()']),
      ],
      openai: [openaiReview()],
    })
    assert.equal(r.code, 0, r.output)
    const sent = everythingSentToModel(r.mock)
    for (const needle of ['hunter2', 'API_KEY=abc', 'secrets/prod.json', 'server.pem', 'id_rsa', 'package-lock', 'yarn.lock', 'bundled()', 'node_modules']) {
      assert.ok(!sent.includes(needle), `${needle} must not be sent to OpenAI`)
    }
    assert.ok(sent.includes('src/app.js'))
    assert.match(r.stdout, /Excluded 9 files from AI review/)
  })

  test('binary and non-code files are excluded', async () => {
    const r = await runScenario({
      files: [appFile(), addedFile('assets/logo.png', ['PNG']), addedFile('docs/spec.pdf', ['PDF'])],
      openai: [openaiReview()],
    })
    const sent = everythingSentToModel(r.mock)
    assert.ok(!sent.includes('logo.png'))
    assert.ok(!sent.includes('spec.pdf'))
  })

  test('Dockerfile, Makefile and config files are reviewed', async () => {
    const r = await runScenario({
      files: [addedFile('Dockerfile', ['FROM node:24']), addedFile('Makefile', ['all:']), addedFile('.github/workflows/ci.yml', ['on: push'])],
      openai: [openaiReview()],
    })
    const prompt = promptOf(r.mock)
    assert.match(prompt, /b\/Dockerfile/)
    assert.match(prompt, /b\/Makefile/)
    assert.match(prompt, /b\/\.github\/workflows\/ci\.yml/)
  })

  test('no reviewable files: passes without calling OpenAI', async () => {
    const r = await runScenario({ files: [addedFile('assets/logo.png', ['PNG'])], openai: [] })
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.openaiCalls().length, 0)
    assert.match(r.output, /no reviewable diff/)
    assert.equal(r.report.parsed.issues.length, 0)
  })
})

describe('secret redaction', { concurrency: 4 }, () => {
  test('AWS keys, GitHub tokens and PEM blocks are redacted before sending', async () => {
    const r = await runScenario({
      files: [
        addedFile('src/config.js', [
          "const aws = 'AKIAIOSFODNN7EXAMPLE'",
          "const gh = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'",
          '-----BEGIN RSA PRIVATE KEY-----',
          'MIIEowIBAAKCAQEAexample',
          '-----END RSA PRIVATE KEY-----',
        ]),
      ],
      openai: [openaiReview()],
    })
    const sent = everythingSentToModel(r.mock)
    assert.ok(!sent.includes('AKIAIOSFODNN7EXAMPLE'))
    assert.ok(!sent.includes('ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'))
    assert.ok(!sent.includes('MIIEowIBAAKCAQEAexample'))
    assert.match(sent, /\[REDACTED_AWS_KEY\]/)
    assert.match(sent, /\[REDACTED_GITHUB_TOKEN\]/)
    assert.match(sent, /\[REDACTED_PEM_BLOCK\]/)
  })

  test('common credential formats are redacted (ENH-03b)', async () => {
    const secrets = {
      openai: 'sk-proj-abc123DEF456ghi789JKL012mno345',
      anthropic: 'sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
      slack: 'xoxb-fake-test-placeholder',
      stripe: 'sk_live_51HxYzAbCdEfGhIjKlMnOp',
      google: 'AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q',
      githubPat: 'github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP',
      jwt: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      urlPassword: 'Sup3rS3cret!',
      assigned: 'correct-horse-battery-staple',
      entropy: 'Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MEFCQ0RFRkc',
    }
    const r = await runScenario({
      files: [
        addedFile('src/config.js', [
          `const a = '${secrets.openai}'`,
          `const a2 = '${secrets.anthropic}'`,
          `const b = '${secrets.slack}'`,
          `const c = '${secrets.stripe}'`,
          `const d = '${secrets.google}'`,
          `const e = '${secrets.githubPat}'`,
          `const f = '${secrets.jwt}'`,
          `const g = 'postgres://admin:${secrets.urlPassword}@db.internal:5432/prod'`,
          `const password = "${secrets.assigned}"`,
          `const blob = '${secrets.entropy}'`,
        ]),
      ],
      openai: [openaiReview()],
    })
    const sent = everythingSentToModel(r.mock)
    const leaked = Object.entries(secrets).filter(([, v]) => sent.includes(v)).map(([k]) => k)
    assert.deepEqual(leaked, [], `leaked to OpenAI: ${leaked.join(', ')}`)
    assert.match(sent, /\[REDACTED_SLACK_TOKEN\]/)
    assert.match(sent, /postgres:\/\/admin:\[REDACTED_URL_PASSWORD\]@db\.internal/, 'host survives, only the password goes')
  })

  test('redaction leaves paths, identifiers, hashes, templates and env lookups alone (ENH-03a)', async () => {
    const keep = [
      'public class OrderService {}',
      'const ghost_session_cleanup_handler_v2 = () => {}',
      "import { x } from '../../components/dashboard/widgets/RevenueChartPanel'",
      'class AbstractSingletonProxyFactoryBeanConfigurationHelper {}',
      "const sha = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'",
      "const password = `${process.env.DB_PASSWORD}`",
      "const apiKey = process.env.API_KEY",
      "const url = 'https://cdn.example.com/assets/images/backgrounds/mountains-at-dawn-wide.jpg'",
    ]
    const r = await runScenario({
      files: [addedFile('src/main/java/com/example/orders/service/OrderService.java', keep)],
      openai: [openaiReview()],
    })
    const prompt = promptOf(r.mock)
    assert.ok(prompt.includes('+++ b/src/main/java/com/example/orders/service/OrderService.java'), 'diff header must survive')
    for (const line of keep) assert.ok(prompt.includes(line), `must survive redaction: ${line}`)
    assert.doesNotMatch(prompt, /REDACTED/)
  })

  test('a credential added in the diff is reported as a security finding without the model seeing it (ENH-03c)', async () => {
    const r = await runScenario({
      files: [addedFile('src/aws.js', ['const client = new S3({', "  accessKeyId: 'AKIAIOSFODNN7EXAMPLE',", '})'])],
      openai: [openaiReview()],
    })
    assert.equal(r.code, 1, 'a committed credential blocks under the default policy')
    assert.ok(!everythingSentToModel(r.mock).includes('AKIAIOSFODNN7EXAMPLE'))
    const body = r.mock.commentWrites()[0].body
    assert.match(body, /\[SECURITY\] Hardcoded credential committed/)
    assert.match(body, /`src\/aws\.js:2`/)
    assert.match(body, /AI Code Review \(CRITICAL\)/)
    assert.equal(r.report.parsed.issues[0].severity, 'security')
    assert.deepEqual(r.report.redactions, [{ file: 'src/aws.js', line: 2, kind: 'AWS_KEY' }])
  })

  test('a credential on a removed line is redacted but not reported as a new finding', async () => {
    const r = await runScenario({
      files: [modifiedFile('src/aws.js', 1, 1, ["-const key = 'AKIAIOSFODNN7EXAMPLE'", "+const key = process.env.AWS_KEY"])],
      openai: [openaiReview()],
    })
    assert.equal(r.code, 0, r.output)
    assert.ok(!everythingSentToModel(r.mock).includes('AKIAIOSFODNN7EXAMPLE'))
    assert.equal(r.report.parsed.issues.length, 0)
  })

  test('line numbers of redactions follow hunk headers and context lines', async () => {
    const r = await runScenario({
      files: [
        modifiedFile('src/a.js', 40, 40, [' const a = 1', ' const b = 2', "+const token = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'"]),
        addedFile('src/b.js', ['x', "const s = 'xoxb-fake-test-placeholder'"]),
      ],
      openai: [openaiReview()],
    })
    assert.deepEqual(
      r.report.redactions.map(x => `${x.file}:${x.line}:${x.kind}`),
      ['src/a.js:42:GITHUB_TOKEN', 'src/b.js:2:SLACK_TOKEN'],
    )
  })

  test('secrets inside review_instructions are redacted too', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview()] },
      { inputs: { review_instructions: 'Our key is AKIAIOSFODNN7EXAMPLE' } },
    )
    assert.ok(!everythingSentToModel(r.mock).includes('AKIAIOSFODNN7EXAMPLE'))
  })

  test('redacts PR metadata and limits PEM redaction to the file and diff side', async () => {
    const secret = 'AKIAIOSFODNN7EXAMPLE'
    const oldFile = modifiedFile('src/old.js', 1, 1, [
      '-const pem = `-----BEGIN PRIVATE KEY-----',
      '-private-key-body',
      '+const pem = process.env.PRIVATE_KEY',
    ])
    oldFile.patch = oldFile.patch.replace(' @@\n', ` @@ const key = '${secret}'\n`)
    const r = await runScenario({
      pr: { title: `Remove ${secret}`, body: `Example: ${secret}` },
      files: [
        oldFile,
        addedFile('src/public.js', [
          '-----BEGIN CERTIFICATE-----',
          'certificate-body',
          '-----END CERTIFICATE-----',
          'export const enabled = true',
        ]),
      ],
      openai: [openaiReview()],
    })
    assert.equal(r.code, 0, r.output)
    const prompt = promptOf(r.mock)
    for (const value of [secret, 'private-key-body', 'certificate-body']) assert.ok(!prompt.includes(value))
    assert.match(prompt, /@@ const key = '\[REDACTED_AWS_KEY\]'/)
    assert.match(prompt, /const pem = process\.env\.PRIVATE_KEY/)
    assert.match(prompt, /export const enabled = true/)
    assert.deepEqual(r.report.redactions, [])
  })
})

describe('size limits and coverage notes', { concurrency: 4 }, () => {
  test('a single oversized file diff is skipped and disclosed in the comment', async () => {
    const big = addedFile('src/big.js', Array.from({ length: 800 }, (_, i) => `const v${i} = compute(${i}) // padding text`))
    const r = await runScenario({ files: [big, appFile()], openai: [openaiReview()] })
    const prompt = promptOf(r.mock)
    assert.match(prompt, /\[File too large for review\]/)
    assert.match(prompt, /return user\.name/)
    assert.match(r.mock.commentWrites()[0].body, /oversized file diff/)
    assert.deepEqual(r.report.diff_metadata.oversizedFiles, ['src/big.js'])
  })

  test('when the PR has more changed files than were fetched, the comment says so', async () => {
    const r = await runScenario({ files: [appFile()], pr: { changed_files: 140 }, openai: [openaiReview()] })
    assert.match(r.mock.commentWrites()[0].body, /Only the first 1 of 140 changed files were fetched/)
    assert.equal(r.report.diff_metadata.fileListCapped, true)
  })

  test('the diff sent to the model never exceeds max_diff_chars (plus the truncation notice)', async () => {
    const files = Array.from({ length: 10 }, (_, i) =>
      addedFile(`src/m${i}.js`, Array.from({ length: 100 }, (_, j) => `const a${j} = b${j} + ${j} // filler`)),
    )
    const r = await runScenario({ files, openai: [openaiReview()] }, { inputs: { max_diff_chars: '8000' } })
    const prompt = promptOf(r.mock)
    const diff = prompt.split('Unified Diff (truncated if large):\n')[1]
    assert.ok(diff.length < 8000 + 200, `diff section was ${diff.length} chars`)
  })
})

describe('PR number resolution and configuration errors', { concurrency: 4 }, () => {
  test('PR number is taken from the event payload', async () => {
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview()] },
      { event: { pull_request: { number: 7 } }, env: { GITHUB_REF: 'refs/heads/whatever' } },
    )
    assert.ok(r.mock.requests(q => q.path === '/repos/acme/widgets/pulls/7').length === 1)
  })

  test('falls back to refs/pull/N/merge when there is no event file', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] }, { event: null, env: { GITHUB_REF: 'refs/pull/31/merge' } })
    assert.equal(r.code, 0, r.output)
    assert.ok(r.mock.requests(q => q.path === '/repos/acme/widgets/pulls/31').length === 1)
  })

  test('never derives a PR number from a branch name (ENH-04)', async () => {
    // Branch "2024-hotfix" used to be parsed as PR #2024 and receive that PR's review comment.
    const r = await runScenario(
      { files: [appFile()], openai: [openaiReview()] },
      { event: { ref: 'refs/heads/2024-hotfix' }, env: { GITHUB_REF: 'refs/heads/2024-hotfix', GITHUB_REF_NAME: '2024-hotfix' } },
    )
    assert.notEqual(r.code, 0)
    assert.equal(r.mock.requests(q => q.path.startsWith('/repos/')).length, 0, 'no GitHub API call at all')
    assert.match(r.output, /Unable to determine pull request number/)
  })

  test('accepts an explicit numeric PR_NUMBER', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] }, { event: null, env: { GITHUB_REF: 'refs/heads/main', PR_NUMBER: '12' } })
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.requests(q => q.path === '/repos/acme/widgets/pulls/12').length, 1)
  })

  test('fails when no PR number can be determined', async () => {
    const r = await runScenario({ files: [appFile()] }, { event: { ref: 'refs/heads/main' }, env: { GITHUB_REF: 'refs/heads/main', GITHUB_REF_NAME: 'main' } })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Unable to determine pull request number/)
  })

  test('fails when github_token is missing', async () => {
    const r = await runScenario({ files: [appFile()] }, { inputs: { github_token: undefined } })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Missing github_token/)
  })

  test('fails when the OpenAI key is missing', async () => {
    const r = await runScenario({ files: [appFile()] }, { inputs: { openai_api_key: undefined } })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Missing openai_api_key/)
  })

  test('fails on malformed GITHUB_REPOSITORY', async () => {
    const r = await runScenario({ files: [appFile()] }, { env: { GITHUB_REPOSITORY: 'no-slash' } })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /invalid GITHUB_REPOSITORY/)
  })
})

describe('model output handling', { concurrency: 4 }, () => {
  test('API errors fail the run (fail closed) and never report a clean review', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiError(401, 'Incorrect API key provided', { type: 'invalid_request_error' })] })
    assert.equal(r.code, 1)
    assert.match(r.output, /AI review failed/)
    assert.ok(!r.mock.commentWrites().some(w => /No issues found/.test(w.body)))
  })

  test('output truncated by max_output_tokens is retried with a doubled budget (ENH-01)', async () => {
    const full = JSON.stringify(review({ overall_risk: 'critical', issues: [issue({ severity: 'critical', title: 'SQL injection' })] }))
    const r = await runScenario(
      {
        files: [appFile()],
        openai: [
          openaiText(full.slice(0, 150), { status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' } }),
          openaiText(full),
        ],
      },
      { inputs: { max_output_tokens: '2000' } },
    )
    assert.equal(r.code, 1, 'the critical finding from the retry must block')
    const calls = r.mock.openaiCalls()
    assert.equal(calls.length, 2)
    assert.equal(calls[1].max_output_tokens, 4000)
    assert.match(r.mock.commentWrites()[0].body, /SQL injection/)
  })

  test('output still truncated after the retry fails the run and never reports a clean review (ENH-01)', async () => {
    const partial = openaiText('{"summary":"Found a critical bug","overall_risk":"crit', { status: 'incomplete', incomplete_details: { reason: 'max_output_tokens' } })
    const r = await runScenario({ files: [appFile()], openai: [partial, partial] })
    assert.equal(r.code, 1)
    assert.match(r.output, /truncated .* even after retrying/)
    assert.ok(!r.mock.commentWrites().some(w => /No issues found/.test(w.body)))
  })

  test('other incomplete statuses fail with the reason (ENH-01)', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiText('{}', { status: 'incomplete', incomplete_details: { reason: 'content_filter' } })] })
    assert.equal(r.code, 1)
    assert.match(r.output, /AI response incomplete \(content_filter\)/)
  })

  test('unparseable output that is not legacy text fails instead of passing as clean (ENH-01)', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiText('{"summary": "Found a critical bug", "overall_risk": "crit')] })
    assert.equal(r.code, 1)
    assert.match(r.output, /not valid JSON .* not in the legacy text format/)
    assert.equal(r.mock.commentWrites().length, 0)
  })

  test('valid JSON with no review envelope fails instead of passing as clean', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiText('{"summary":"Looks good"}')] })
    assert.equal(r.code, 1)
    assert.match(r.output, /must contain a summary, overall_risk, and issues array/)
    assert.equal(r.mock.commentWrites().length, 0)
  })

  test('a model refusal is reported as a refusal (ENH-17)', async () => {
    const body = responsesBody('')
    body.output[0].content = [{ type: 'refusal', refusal: 'I cannot help with that.' }]
    const r = await runScenario({ files: [appFile()], openai: [{ status: 200, body }] })
    assert.equal(r.code, 1)
    assert.match(r.output, /refused to review this change: I cannot help with that/)
  })

  test('empty model output fails the run', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiText('')] })
    assert.equal(r.code, 1)
    assert.match(r.output, /AI returned empty response/)
  })

  test('legacy plain-text output with [SEVERITY] markers is still parsed', async () => {
    const text = [
      'OVERALL RISK: HIGH',
      'One blocking problem found.',
      '',
      '[HIGH] Possible null dereference - src/app.js:2',
      'user can be undefined when no match is found.',
      'Suggestion: return early when user is undefined.',
      '',
      '[LOW] Minor naming nit - src/app.js:1',
      'Consider a clearer name.',
    ].join('\n')
    const r = await runScenario({ files: [appFile()], openai: [openaiText(text)] })
    assert.equal(r.code, 1, 'HIGH finding should block')
    const parsed = r.report.parsed
    assert.equal(parsed.overall_risk, 'high')
    assert.equal(parsed.issues.length, 2)
    assert.deepEqual(
      { file: parsed.issues[0].file, line: parsed.issues[0].line, severity: parsed.issues[0].severity },
      { file: 'src/app.js', line: 2, severity: 'high' },
    )
    assert.equal(parsed.issues[0].suggestion, 'return early when user is undefined.')
  })

  test('schema-violating values are normalised instead of crashing', async () => {
    const r = await runScenario({
      files: [appFile()],
      openai: [openaiText(JSON.stringify({ summary: '', overall_risk: 'apocalyptic', issues: [{ severity: 'bogus', line: '12' }, null] }))],
    })
    assert.equal(r.code, 0, r.output)
    const { parsed } = r.report
    assert.equal(parsed.summary, 'AI review completed')
    assert.equal(parsed.overall_risk, 'low')
    assert.equal(parsed.issues.length, 1)
    assert.equal(parsed.issues[0].severity, 'info')
    assert.equal(parsed.issues[0].file, 'unknown')
    assert.equal(parsed.issues[0].line, null)
  })
})
