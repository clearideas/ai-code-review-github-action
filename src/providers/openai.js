// OpenAI provider: the Responses API with strict JSON-schema output.
//
// Implements the provider contract described in ../model.js. Everything in
// here is specific to the shape of OpenAI requests, errors and responses;
// nothing outside this file should need to know about them.
import { OpenAI } from 'openai'

// Options that some models reject. Each is removed individually, and only
// when the API names it, so the others keep working as configured.
const OPTIONAL_MODEL_PARAMS = new Set(['temperature', 'reasoning', 'max_output_tokens'])

function rejectedParam(error) {
  const message = `${error.message || ''} ${error.error?.message || ''}`
  if (!/unsupported|unknown|invalid|not supported|unrecognized/i.test(message)) return null
  const named = error.param || error.error?.param || message.match(/['"`]([a-z_.]+)['"`]/i)?.[1] || ''
  return named.split('.')[0] || null
}

/** The single prompt string the Responses API receives as `input`. */
function buildInput({ system, user }) {
  return `${system}\n\nUser Request:\n${user}`
}

function buildParams({ model, prompt, schema, maxOutputTokens, reasoningEffort, temperature, omit }) {
  const params = {
    model,
    input: buildInput(prompt),
    temperature,
    max_output_tokens: maxOutputTokens,
    reasoning: { effort: reasoningEffort },
    store: false,
    text: {
      format: {
        type: 'json_schema',
        name: 'ai_code_review',
        strict: true,
        schema,
      },
    },
  }
  for (const name of omit) delete params[name]
  return params
}

function finishOf(ai) {
  const refusal = (ai.output || []).flatMap(item => item.content || []).find(content => content.type === 'refusal')
  if (refusal) return { finishReason: 'refusal', reason: refusal.refusal }
  if (ai.status === 'incomplete' && ai.incomplete_details?.reason === 'max_output_tokens') {
    return { finishReason: 'length', reason: 'max_output_tokens' }
  }
  if (ai.status && ai.status !== 'completed') {
    return { finishReason: 'incomplete', reason: ai.incomplete_details?.reason || ai.error?.message || ai.status }
  }
  return { finishReason: 'complete', reason: null }
}

export function createOpenAIProvider({ apiKey }) {
  const client = new OpenAI({ apiKey })

  return {
    name: 'openai',

    async generateReview(request) {
      const removed = [...(request.omit || [])]
      let current = buildParams({ ...request, omit: removed })
      for (;;) {
        try {
          const response = await client.responses.create(current)
          const { input: _input, text: _format, ...usedParams } = current
          return {
            text: response.output_text || response.response?.content || response.content || '',
            ...finishOf(response),
            outputTokenLimit: current.max_output_tokens ?? null,
            usedParams,
            removedParams: removed,
            skippedParams: [],
            usage: response.usage ?? null,
            raw: response,
          }
        } catch (error) {
          const param = rejectedParam(error)
          if (param === 'store') {
            throw new Error(
              `This model rejected "store: false". Refusing to continue because review data would be retained by the provider: ${error.message}`,
            )
          }
          if (!param || !OPTIONAL_MODEL_PARAMS.has(param) || !(param in current)) throw error
          console.warn(`Model rejected "${param}"; retrying without it.`)
          const { [param]: _dropped, ...rest } = current
          current = rest
          removed.push(param)
        }
      }
    },
  }
}
