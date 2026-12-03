// Records the exact request the action sends to each provider for a fixed scenario.
//
//   node test/golden/capture-requests.mjs
//
// The results are committed as openai-request.json / anthropic-request.json
// and compared by test/golden.test.mjs, so any change to the prompt text or
// request parameters is a deliberate, reviewed change.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { runScenario } from '../helpers/run-action.mjs'
import { goldenScenario, goldenInputs, goldenAnthropicInputs } from './scenario.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))

async function capture(provider, inputs, file) {
  const r = await runScenario(goldenScenario(provider), { inputs })
  if (r.code !== 0) throw new Error(`capture run failed:\n${r.output}`)
  const [request] = r.mock.modelCalls()
  fs.writeFileSync(path.join(here, file), JSON.stringify(request, null, 2) + '\n')
  console.log(`wrote test/golden/${file}`)
}

await capture('openai', goldenInputs, 'openai-request.json')
await capture('anthropic', goldenAnthropicInputs, 'anthropic-request.json')
