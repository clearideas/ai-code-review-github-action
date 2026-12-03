// Model access: picks a provider and runs the review request through it.
//
// A provider is an object `{ name, generateReview(request) }` where
//
//   request = {
//     model,            // model id as configured
//     prompt,           // { system, user } built by getReviewPrompt()
//     schema,           // JSON schema the output must match
//     maxOutputTokens,  // output budget
//     reasoningEffort,  // 'low' | 'medium' | 'high'
//     temperature,      // requested sampling temperature
//     omit,             // optional: provider option names not to send again (from a previous result)
//   }
//
// and the result is normalised so nothing outside the provider needs to know
// how the API reports completion:
//
//   {
//     text,             // model output to parse (may be empty)
//     finishReason,     // 'complete' | 'length' | 'refusal' | 'incomplete'
//     reason,           // detail for 'refusal' / 'incomplete', else null
//     outputTokenLimit, // output budget actually sent, or null if the model would not take one
//     usedParams,       // request options as sent, minus prompt and schema (for the report)
//     removedParams,    // options the API rejected and were dropped on retry
//     skippedParams,    // options not sent because the model reports no support for them
//     usage,            // token usage as reported by the API, or null
//     raw,              // the full API response
//   }
import { createOpenAIProvider } from './providers/openai.js'
import { createAnthropicProvider } from './providers/anthropic.js'

export const PROVIDERS = ['openai', 'anthropic']

/**
 * Which provider serves a model. An explicit `ai_provider` input wins;
 * otherwise Claude models go to Anthropic and everything else to OpenAI.
 */
export function resolveProvider(providerInput, model) {
  const explicit = (providerInput || '').trim().toLowerCase()
  if (explicit) {
    if (!PROVIDERS.includes(explicit)) {
      throw new Error(`Invalid ai_provider "${providerInput}": expected one of ${PROVIDERS.join(', ')}`)
    }
    return explicit
  }
  return /^claude/i.test((model || '').trim()) ? 'anthropic' : 'openai'
}

export function createProvider(name, { apiKey }) {
  if (name === 'anthropic') return createAnthropicProvider({ apiKey })
  if (name === 'openai') return createOpenAIProvider({ apiKey })
  throw new Error(`Unknown provider "${name}"`)
}

/**
 * Run the review request and make sure the result is usable.
 *
 * A response cut off by the output budget is unparseable JSON. Never treat
 * that as "no issues": retry once with a doubled budget, then fail loudly.
 * Refusals, other incomplete responses and empty output fail as well.
 */
export async function generateReview(provider, request) {
  let result = await provider.generateReview(request)

  if (result.finishReason === 'length' && result.outputTokenLimit) {
    const bigger = request.maxOutputTokens * 2
    console.warn(`AI response was truncated at ${result.outputTokenLimit} output tokens; retrying with ${bigger}.`)
    result = await provider.generateReview({ ...request, maxOutputTokens: bigger, omit: result.removedParams })
  }
  if (result.finishReason === 'length') {
    throw new Error(
      `AI response was truncated at ${result.outputTokenLimit} output tokens even after retrying. ` +
        'Raise max_output_tokens, lower reasoning_effort, or reduce max_diff_chars.',
    )
  }
  if (result.finishReason === 'refusal') throw new Error(`AI model refused to review this change: ${result.reason}`)
  if (result.finishReason === 'incomplete') throw new Error(`AI response incomplete (${result.reason})`)
  if (!result.text || result.text.trim() === '') throw new Error('AI returned empty response')
  return result
}
