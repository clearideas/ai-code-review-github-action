// Regression tests for reviewing with Anthropic (Claude) models.
//
// Provider routing, the Messages API request shape (driven by the model's
// reported capabilities), compatibility fallbacks, and the normalised handling
// of truncation, refusals and malformed output. The parts of the pipeline that
// are provider-neutral (comments, policy, redaction, reports) are spot-checked
// here to prove they behave identically whichever provider is in use.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { runScenario, promptOf, everythingSentToModel } from './helpers/run-action.mjs'
import { createRepo } from './helpers/git-repo.mjs'
import {
  addedFile,
  issue,
  review,
  openaiReview,
  anthropicReview,
  anthropicText,
  anthropicError,
  anthropicModel,
  messagesBody,
  CAPABILITIES,
} from './helpers/fixtures.mjs'

const MARKER = '<!-- ai-code-review-bot -->'
const appFile = () => addedFile('src/app.js', ['const user = users.find(u => u.id === id)', 'return user.name'])
const claude = (inputs = {}) => ({ inputs: { ai_model: 'claude-sonnet-4-5', ...inputs } })

describe('provider routing', { concurrency: 4 }, () => {
  test('a claude-* model is routed to Anthropic without any ai_provider input', async () => {
    const r = await runScenario({ files: [appFile()], anthropic: [anthropicReview({ summary: 'Fine.' })] }, claude())
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.anthropicCalls().length, 1)
    assert.equal(r.mock.openaiCalls().length, 0)
    assert.equal(r.report.provider, 'anthropic')
    assert.equal(r.report.model, 'claude-sonnet-4-5')
    assert.match(r.output, /AI Model being used: claude-sonnet-4-5 \(anthropic\)/)
    assert.match(r.mock.commentWrites()[0].body, /No issues found/)
  })

  test('any other model name keeps going to OpenAI', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] }, { inputs: { ai_model: 'gpt-5.5' } })
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.openaiCalls().length, 1)
    assert.equal(r.mock.anthropicCalls().length, 0)
    assert.equal(r.mock.modelLookups().length, 0, 'the OpenAI path never touches the Anthropic Models API')
    assert.equal(r.report.provider, 'openai')
  })

  test('ai_provider: anthropic overrides the model-name rule', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()] },
      { inputs: { ai_model: 'my-gateway-alias', ai_provider: 'anthropic' } },
    )
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.anthropicCalls()[0].model, 'my-gateway-alias')
    assert.equal(r.report.provider, 'anthropic')
  })

  test('ai_provider: openai sends a claude-named model to OpenAI', async () => {
    const r = await runScenario({ files: [appFile()], openai: [openaiReview()] }, claude({ ai_provider: 'OpenAI' }))
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.openaiCalls()[0].model, 'claude-sonnet-4-5')
    assert.equal(r.mock.anthropicCalls().length, 0)
  })

  test('an unknown ai_provider fails before anything is called', async () => {
    const r = await runScenario({ files: [appFile()] }, claude({ ai_provider: 'gemini' }))
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Invalid ai_provider "gemini": expected one of openai, anthropic/)
    assert.equal(r.mock.requests().length, 0)
  })

  test('a Claude model without an Anthropic key fails clearly, even when an OpenAI key is present', async () => {
    const r = await runScenario({ files: [appFile()] }, claude({ anthropic_api_key: undefined }))
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Missing anthropic_api_key input \(model "claude-sonnet-4-5" is served by anthropic\)/)
  })

  test('the OpenAI key is not required when reviewing with a Claude model', async () => {
    const r = await runScenario({ files: [appFile()], anthropic: [anthropicReview()] }, claude({ openai_api_key: undefined }))
    assert.equal(r.code, 0, r.output)
  })

  test('local mode takes ANTHROPIC_API_KEY from the shell', async () => {
    const repo = createRepo({ changes: { 'src/app.js': 'export const b = 2\n' } })
    const r = await runScenario(
      { anthropic: [anthropicReview({ summary: 'Local via Claude.' })] },
      { args: ['--local'], cwd: repo.root, env: { ANTHROPIC_API_KEY: 'sk-ant-local', BASE_REF: 'main', INPUT_AI_MODEL: 'claude-haiku-4-5' } },
    )
    assert.equal(r.code, 0, r.output)
    assert.match(r.stdout, /Local via Claude\./)
    assert.equal(r.mock.anthropicCalls().length, 1)
    assert.equal(r.mock.requests(q => q.path.startsWith('/repos/')).length, 0)
  })

  test('local mode with a Claude model and no ANTHROPIC_API_KEY fails', async () => {
    const repo = createRepo({ changes: { 'src/app.js': 'export const b = 2\n' } })
    const r = await runScenario({}, { args: ['--local'], cwd: repo.root, env: { OPENAI_API_KEY: 'sk-test', BASE_REF: 'main', INPUT_AI_MODEL: 'claude-haiku-4-5' } })
    assert.notEqual(r.code, 0)
    assert.match(r.output, /Missing anthropic_api_key/)
  })
})

describe('request shape follows the model capabilities', { concurrency: 4 }, () => {
  test('a current model: effort level, adaptive thinking, JSON schema output, no temperature', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()] },
      claude({ max_output_tokens: '1234', reasoning_effort: 'high' }),
    )
    assert.equal(r.code, 0, r.output)
    assert.deepEqual(r.mock.modelLookups(), ['claude-sonnet-4-5'])
    const call = r.mock.anthropicCalls()[0]
    assert.equal(call.model, 'claude-sonnet-4-5')
    assert.equal(call.max_tokens, 1234)
    assert.equal(call.output_config.effort, 'high')
    assert.equal(call.output_config.format.type, 'json_schema')
    assert.deepEqual(call.output_config.format.schema.required, ['summary', 'overall_risk', 'issues'])
    assert.deepEqual(call.thinking, { type: 'adaptive' })
    assert.equal(call.temperature, undefined, 'temperature cannot be set while thinking is on')
    assert.equal(typeof call.system, 'string')
    assert.equal(call.messages.length, 1)
    assert.equal(call.messages[0].role, 'user')
    assert.equal(call.store, undefined, 'store is an OpenAI-only option')
    assert.deepEqual(r.report.model_options.skipped_by_model_capabilities, [])
    assert.deepEqual(r.report.model_options.removed_by_compatibility_retry, [])
    assert.equal(r.report.model_options.output_config.format, 'json_schema', 'the report names the format but does not repeat the schema')
    assert.deepEqual(r.report.usage, { input_tokens: 1000, output_tokens: 200 })
  })

  test('a model with manual thinking budgets: budget from reasoning_effort, added on top of max_output_tokens', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()], anthropicModel: anthropicModel(CAPABILITIES.manualThinking) },
      claude({ max_output_tokens: '6000', reasoning_effort: 'medium' }),
    )
    assert.equal(r.code, 0, r.output)
    const call = r.mock.anthropicCalls()[0]
    assert.deepEqual(call.thinking, { type: 'enabled', budget_tokens: 6144 })
    assert.equal(call.max_tokens, 6000 + 6144, 'thinking tokens count towards max_tokens')
    assert.equal(call.output_config.effort, undefined)
    assert.equal(call.output_config.format.type, 'json_schema')
    assert.equal(call.temperature, undefined)
    assert.deepEqual(r.report.model_options.skipped_by_model_capabilities, [])
  })

  test('a basic model: no reasoning controls, no structured output, schema goes into the prompt, temperature 0', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()], anthropicModel: anthropicModel(CAPABILITIES.basic) },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    const call = r.mock.anthropicCalls()[0]
    assert.equal(call.output_config, undefined)
    assert.equal(call.thinking, undefined)
    assert.equal(call.temperature, 0)
    assert.match(call.system, /Respond with a single JSON object/)
    assert.match(call.system, /"overall_risk"/)
    assert.deepEqual(r.report.model_options.skipped_by_model_capabilities, ['effort', 'format'])
  })

  test('the requested effort level only is sent when the model supports that level', async () => {
    const caps = { effort: { supported: true, low: { supported: true }, medium: { supported: false }, high: { supported: true }, max: { supported: true } } }
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()], anthropicModel: anthropicModel(caps) },
      claude({ reasoning_effort: 'medium' }),
    )
    assert.equal(r.code, 0, r.output)
    const call = r.mock.anthropicCalls()[0]
    assert.equal(call.output_config.effort, undefined)
    assert.deepEqual(call.thinking, { type: 'enabled', budget_tokens: 6144 }, 'falls back to a manual budget')
  })

  test('a model that reports no capabilities gets effort and structured output, but no thinking', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()], anthropicModel: anthropicModel(null) },
      claude({ reasoning_effort: 'low' }),
    )
    assert.equal(r.code, 0, r.output)
    const call = r.mock.anthropicCalls()[0]
    assert.equal(call.output_config.effort, 'low')
    assert.equal(call.output_config.format.type, 'json_schema')
    assert.equal(call.thinking, undefined)
    assert.equal(call.temperature, 0)
  })

  test('when the Models API is unavailable the review still runs, with a warning', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview()], anthropicModel: { status: 404, body: { type: 'error', error: { type: 'not_found_error', message: 'model not found' } } } },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    assert.match(r.output, /Could not read capabilities for claude-sonnet-4-5/)
    assert.equal(r.mock.anthropicCalls()[0].output_config.effort, 'medium')
  })

  test('capabilities are looked up once per run, even when the model call is retried', async () => {
    const full = JSON.stringify(review({ issues: [issue({ severity: 'low' })] }))
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicText(full.slice(0, 40), { stop_reason: 'max_tokens' }), anthropicText(full)] },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.anthropicCalls().length, 2)
    assert.equal(r.mock.modelLookups().length, 1)
  })

  test('prompt contains the PR title, description, the diff and repo-specific instructions', async () => {
    const r = await runScenario(
      { pr: { title: 'Add lookup', body: 'Looks up users by id' }, files: [appFile()], anthropic: [anthropicReview()] },
      claude({ review_instructions: 'Controllers receive validated input.' }),
    )
    const prompt = promptOf(r.mock)
    assert.match(prompt, /Pull Request Title: Add lookup/)
    assert.match(prompt, /Looks up users by id/)
    assert.match(prompt, /\+const user = users\.find/)
    assert.match(prompt, /Repository-specific review instructions:\nControllers receive validated input\./)
    const call = r.mock.anthropicCalls()[0]
    assert.match(call.system, /Review this pull request from unified diffs only/)
    assert.match(call.messages[0].content, /Unified Diff/)
    assert.doesNotMatch(call.system, /Unified Diff/, 'the diff belongs in the user turn, not the system prompt')
  })
})

describe('compatibility fallback when capabilities are unknown', { concurrency: 4 }, () => {
  const unknown = anthropicModel(null)

  test('an option the API rejects by name is dropped and the call retried, keeping the rest', async () => {
    const r = await runScenario(
      {
        files: [appFile()],
        anthropicModel: unknown,
        anthropic: [anthropicError(400, 'output_config.effort: Extra inputs are not permitted'), anthropicReview()],
      },
      claude({ reasoning_effort: 'high' }),
    )
    assert.equal(r.code, 0, r.output)
    const calls = r.mock.anthropicCalls()
    assert.equal(calls.length, 2)
    assert.equal(calls[0].output_config.effort, 'high')
    assert.equal(calls[1].output_config.effort, undefined)
    assert.equal(calls[1].output_config.format.type, 'json_schema', 'structured output is kept')
    assert.equal(calls[1].temperature, 0)
    assert.deepEqual(r.report.model_options.removed_by_compatibility_retry, ['effort'])
    assert.match(r.output, /Model rejected "effort"; retrying without it/)
  })

  test('a rejection naming output_config as a whole drops both effort and format', async () => {
    const r = await runScenario(
      {
        files: [appFile()],
        anthropicModel: unknown,
        anthropic: [anthropicError(400, 'output_config: Extra inputs are not permitted'), anthropicReview()],
      },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    const calls = r.mock.anthropicCalls()
    assert.equal(calls.length, 2)
    assert.equal(calls[1].output_config, undefined)
    assert.match(calls[1].system, /Respond with a single JSON object/, 'the schema moves into the prompt')
    assert.deepEqual(r.report.model_options.removed_by_compatibility_retry, ['effort', 'format'])
  })

  test('the same option is never retried twice', async () => {
    const r = await runScenario(
      {
        files: [appFile()],
        anthropicModel: unknown,
        anthropic: [
          anthropicError(400, 'temperature: not supported by this model'),
          anthropicError(400, 'temperature: not supported by this model'),
          anthropicReview(),
        ],
      },
      claude(),
    )
    assert.equal(r.code, 1)
    assert.equal(r.mock.anthropicCalls().length, 2)
    assert.match(r.output, /AI review failed/)
  })

  test('a 400 that is not about an optional parameter is not retried', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropicModel: unknown, anthropic: [anthropicError(400, 'messages.0.content: field required'), anthropicReview()] },
      claude(),
    )
    assert.equal(r.code, 1)
    assert.equal(r.mock.anthropicCalls().length, 1)
    assert.match(r.output, /AI review failed/)
  })

  test('authentication and server errors fail closed without retrying', async () => {
    for (const reply of [anthropicError(401, 'invalid x-api-key', { type: 'authentication_error' }), anthropicError(529, 'Overloaded', { type: 'overloaded_error' })]) {
      const r = await runScenario({ files: [appFile()], anthropic: [reply, reply, reply] }, claude())
      assert.equal(r.code, 1)
      assert.match(r.output, /AI review failed/)
      assert.ok(!r.mock.commentWrites().some(w => /No issues found/.test(w.body)))
    }
  })

  test('with known capabilities, an unexpected rejection of an option still falls back', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicError(400, 'thinking: adaptive is not available for this model'), anthropicReview()] },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    const calls = r.mock.anthropicCalls()
    assert.equal(calls.length, 2)
    assert.equal(calls[1].thinking, undefined)
    assert.equal(calls[1].temperature, 0, 'temperature comes back once thinking is off')
    assert.equal(calls[1].output_config.effort, 'medium')
  })
})

describe('model output handling', { concurrency: 4 }, () => {
  test('output stopped by max_tokens is retried with a doubled budget (ENH-01)', async () => {
    const full = JSON.stringify(review({ overall_risk: 'critical', issues: [issue({ severity: 'critical', title: 'SQL injection' })] }))
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicText(full.slice(0, 150), { stop_reason: 'max_tokens' }), anthropicText(full)] },
      claude({ max_output_tokens: '2000' }),
    )
    assert.equal(r.code, 1, 'the critical finding from the retry must block')
    const calls = r.mock.anthropicCalls()
    assert.equal(calls.length, 2)
    assert.equal(calls[0].max_tokens, 2000)
    assert.equal(calls[1].max_tokens, 4000)
    assert.match(r.mock.commentWrites()[0].body, /SQL injection/)
  })

  test('the doubled budget keeps the thinking budget on top for manual-thinking models', async () => {
    const full = JSON.stringify(review())
    const r = await runScenario(
      {
        files: [appFile()],
        anthropicModel: anthropicModel(CAPABILITIES.manualThinking),
        anthropic: [anthropicText(full.slice(0, 20), { stop_reason: 'max_tokens' }), anthropicText(full)],
      },
      claude({ max_output_tokens: '2000', reasoning_effort: 'low' }),
    )
    assert.equal(r.code, 0, r.output)
    const calls = r.mock.anthropicCalls()
    assert.equal(calls[0].max_tokens, 2000 + 2048)
    assert.equal(calls[1].max_tokens, 4000 + 2048)
  })

  test('the model token limit reduces manual thinking to preserve the configured output budget', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropicModel: anthropicModel(CAPABILITIES.manualThinking, { max_tokens: 8192 }), anthropic: [anthropicReview()] },
      claude({ max_output_tokens: '6000', reasoning_effort: 'high' }),
    )
    assert.equal(r.code, 0, r.output)
    const [request] = r.mock.anthropicCalls()
    assert.equal(request.max_tokens, 8192)
    assert.deepEqual(request.thinking, { type: 'enabled', budget_tokens: 2192 })
    assert.equal(request.temperature, undefined)
    assert.match(r.output, /Requested 22384 output tokens but claude-sonnet-4-5 allows at most 8192; using 8192/)
  })

  test('manual thinking is omitted when its minimum budget would reduce the configured output', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropicModel: anthropicModel(CAPABILITIES.manualThinking, { max_tokens: 6500 }), anthropic: [anthropicReview()] },
      claude({ max_output_tokens: '6000', reasoning_effort: 'high' }),
    )
    assert.equal(r.code, 0, r.output)
    const [request] = r.mock.anthropicCalls()
    assert.equal(request.max_tokens, 6000)
    assert.equal(request.thinking, undefined)
    assert.equal(request.temperature, 0)
  })

  test('large budgets are sent without the SDK demanding streaming', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropicModel: anthropicModel(CAPABILITIES.manualThinking), anthropic: [anthropicReview()] },
      claude({ max_output_tokens: '20000', reasoning_effort: 'high' }),
    )
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.anthropicCalls()[0].max_tokens, 20000 + 16384)
  })

  test('output still truncated after the retry fails the run and never reports a clean review (ENH-01)', async () => {
    const partial = anthropicText('{"summary":"Found a critical bug","overall_risk":"crit', { stop_reason: 'max_tokens' })
    const r = await runScenario({ files: [appFile()], anthropic: [partial, partial] }, claude())
    assert.equal(r.code, 1)
    assert.match(r.output, /truncated .* even after retrying/)
    assert.ok(!r.mock.commentWrites().some(w => /No issues found/.test(w.body)))
  })

  test('a refusal is reported with the explanation from stop_details (ENH-17)', async () => {
    const body = messagesBody('', { stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'cyber', explanation: 'This looks like exploit development.' } })
    const r = await runScenario({ files: [appFile()], anthropic: [{ status: 200, body }] }, claude())
    assert.equal(r.code, 1)
    assert.match(r.output, /refused to review this change: This looks like exploit development\./)
  })

  test('a refusal without an explanation still names the category', async () => {
    const body = messagesBody('', { stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'general_harms', explanation: null } })
    const r = await runScenario({ files: [appFile()], anthropic: [{ status: 200, body }] }, claude())
    assert.equal(r.code, 1)
    assert.match(r.output, /refused to review this change: policy category: general_harms/)
  })

  test('other stop reasons fail with the reason (ENH-01)', async () => {
    const r = await runScenario({ files: [appFile()], anthropic: [anthropicText('{}', { stop_reason: 'model_context_window_exceeded' })] }, claude())
    assert.equal(r.code, 1)
    assert.match(r.output, /AI response incomplete \(model_context_window_exceeded\)/)
  })

  test('empty model output fails the run', async () => {
    const r = await runScenario({ files: [appFile()], anthropic: [anthropicText('')] }, claude())
    assert.equal(r.code, 1)
    assert.match(r.output, /AI returned empty response/)
  })

  test('thinking blocks are ignored and a ```json fence around the output is tolerated', async () => {
    const json = JSON.stringify(review({ summary: 'Fenced but fine.', issues: [issue({ severity: 'low' })] }))
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicText('```json\n' + json + '\n```', { thinking: 'Let me look at the diff...' })] },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    assert.equal(r.report.parsed.summary, 'Fenced but fine.')
    assert.equal(r.report.parsed.issues.length, 1)
    assert.doesNotMatch(r.report.raw_response, /Let me look at the diff/)
  })

  test('unparseable output that is not legacy text fails instead of passing as clean (ENH-01)', async () => {
    const r = await runScenario({ files: [appFile()], anthropic: [anthropicText('{"summary": "Found a critical bug", "overall_risk": "crit')] }, claude())
    assert.equal(r.code, 1)
    assert.match(r.output, /not valid JSON .* not in the legacy text format/)
    assert.equal(r.mock.commentWrites().length, 0)
  })

  test('legacy plain-text output with [SEVERITY] markers is still parsed', async () => {
    const text = ['OVERALL RISK: HIGH', '', '[HIGH] Null dereference - src/app.js:2', 'user may be undefined.', 'Suggestion: guard it.'].join('\n')
    const r = await runScenario({ files: [appFile()], anthropic: [anthropicText(text)] }, claude())
    assert.equal(r.code, 1)
    assert.equal(r.report.parsed.issues[0].severity, 'high')
    assert.equal(r.report.parsed.issues[0].line, 2)
  })

  test('schema-violating values are normalised, which matters because Claude schemas are advisory for enums', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicText(JSON.stringify({ summary: 'ok', overall_risk: 'severe', issues: [{ file: 'src/app.js', severity: 'blocker', title: 'x', detail: 'y' }] }))] },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    assert.equal(r.report.parsed.overall_risk, 'low')
    assert.equal(r.report.parsed.issues[0].severity, 'info')
  })
})

describe('the provider-neutral pipeline behaves the same with Claude', { concurrency: 4 }, () => {
  test('findings are rendered and the default policy blocks on high', async () => {
    const r = await runScenario(
      { files: [appFile()], anthropic: [anthropicReview({ overall_risk: 'high', issues: [issue({ severity: 'high', title: 'Missing guard', line: 2 })] })] },
      claude(),
    )
    assert.equal(r.code, 1)
    const body = r.mock.commentWrites()[0].body
    assert.ok(body.startsWith(MARKER))
    assert.match(body, /\[HIGH\] Missing guard/)
    assert.match(body, /`src\/app\.js:2`/)
  })

  test('updates the existing bot comment instead of creating a new one', async () => {
    const r = await runScenario(
      {
        files: [appFile()],
        comments: [{ id: 7, body: `${MARKER}\nold\n${MARKER}`, user: { login: 'github-actions[bot]', type: 'Bot' } }],
        anthropic: [anthropicReview()],
      },
      claude(),
    )
    assert.equal(r.code, 0, r.output)
    const writes = r.mock.commentWrites()
    assert.equal(writes.length, 1)
    assert.equal(writes[0].method, 'PATCH')
  })

  test('credentials are redacted before the diff reaches Anthropic and reported as findings', async () => {
    const r = await runScenario(
      { files: [addedFile('src/config.js', ['const key = "AKIAIOSFODNN7EXAMPLE"'])], anthropic: [anthropicReview()] },
      claude(),
    )
    assert.equal(r.code, 1)
    const sent = everythingSentToModel(r.mock)
    assert.doesNotMatch(sent, /AKIAIOSFODNN7EXAMPLE/)
    assert.match(sent, /\[REDACTED_AWS_KEY\]/)
    assert.equal(r.report.parsed.issues[0].severity, 'security')
  })

  test('no reviewable files: passes without calling Anthropic at all', async () => {
    const r = await runScenario({ files: [addedFile('logo.png', ['x'])], anthropic: [] }, claude())
    assert.equal(r.code, 0, r.output)
    assert.equal(r.mock.anthropicCalls().length, 0)
    assert.equal(r.mock.modelLookups().length, 0)
    assert.equal(r.report.provider, 'anthropic')
  })
})
