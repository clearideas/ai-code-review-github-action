// Golden tests: the exact request the action sends to the model for a fixed
// scenario, and the shape of the report it writes. These pin down what
// existing users see, so a refactor of the model-access code can be proven
// behaviour-preserving. To change them deliberately, re-run the capture
// script in test/golden/ and review the diff.
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runScenario } from './helpers/run-action.mjs'
import { goldenScenario, goldenInputs, goldenAnthropicInputs } from './golden/scenario.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const golden = name => JSON.parse(fs.readFileSync(path.join(here, 'golden', name), 'utf8'))

// Every key of the v1.3.0 report, with its JSON type. New keys may be added; none may go.
const REPORT_KEYS_V1_3 = {
  raw_response: 'string',
  parsed: 'object',
  timestamp: 'string',
  model: 'string',
  model_options: 'object',
  mode: 'string',
  diff_metadata: 'object',
  redactions: 'object',
}
const MODEL_OPTIONS_KEYS_V1_3 = ['model', 'temperature', 'max_output_tokens', 'reasoning', 'store', 'removed_by_compatibility_retry']

describe('golden', { concurrency: 2 }, () => {
  test('request to OpenAI matches the recorded golden byte for byte', async () => {
    const r = await runScenario(goldenScenario(), { inputs: goldenInputs })
    assert.equal(r.code, 0, r.output)
    const [request] = r.mock.openaiCalls()
    assert.deepEqual(request, golden('openai-request.json'))
  })

  test('request to Anthropic matches the recorded golden byte for byte', async () => {
    const r = await runScenario(goldenScenario('anthropic'), { inputs: goldenAnthropicInputs })
    assert.equal(r.code, 0, r.output)
    const [request] = r.mock.anthropicCalls()
    assert.deepEqual(request, golden('anthropic-request.json'))
  })

  test('report keeps every v1.3.0 key with the same type', async () => {
    const r = await runScenario(goldenScenario(), { inputs: goldenInputs })
    assert.equal(r.code, 0, r.output)
    for (const [key, type] of Object.entries(REPORT_KEYS_V1_3)) {
      assert.ok(key in r.report, `report is missing "${key}"`)
      assert.equal(typeof r.report[key], type, `report.${key} should be a ${type}`)
    }
    for (const key of MODEL_OPTIONS_KEYS_V1_3) assert.ok(key in r.report.model_options, `model_options is missing "${key}"`)
    assert.equal(r.report.model_options.model, 'gpt-golden')
    assert.equal(r.report.model_options.max_output_tokens, 4321)
    assert.deepEqual(r.report.model_options.reasoning, { effort: 'low' })
    assert.equal(r.report.model_options.store, false)
    assert.ok(!('input' in r.report.model_options) && !('text' in r.report.model_options), 'prompt and schema are not repeated in the report')
  })
})
