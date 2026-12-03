// Anthropic provider: the Messages API with JSON-schema structured output.
//
// Implements the provider contract described in ../model.js. Everything in
// here is specific to the shape of Anthropic requests, errors and responses;
// nothing outside this file should need to know about them.
//
// Which optional parameters a Claude model accepts (reasoning effort, extended
// thinking, structured output) varies by model. Rather than maintaining a list
// here, the provider asks Anthropic's Models API for the model's capabilities
// once per run and only sends what is supported. If the capabilities cannot be
// read (older model, proxy without a Models endpoint), it sends the optional
// parameters and, if the API rejects one by name, drops that one and retries.
import { Anthropic } from '@anthropic-ai/sdk'
import { jsonSchemaOutputFormat } from '@anthropic-ai/sdk/helpers/json-schema'

// Manual extended thinking budgets for models that take a token budget rather
// than an effort level. Approximate equivalents of low/medium/high.
const THINKING_BUDGET_TOKENS = { low: 2048, medium: 6144, high: 16384 }
const MIN_THINKING_BUDGET = 1024

// Optional request parameters the API may reject depending on the model. Only
// these are ever dropped on a rejection; anything else is a real error.
const OPTIONAL_PARAMS = ['effort', 'format', 'thinking', 'temperature']

// Without an explicit timeout the SDK refuses non-streaming requests whose
// max_tokens it estimates could take over 10 minutes (about 21k tokens). A
// review with a high thinking budget and a doubled output budget is well
// within what a CI job can wait for, so set the limit ourselves.
const REQUEST_TIMEOUT_MS = 10 * 60 * 1000

/**
 * Which optional parameter a 400 from the API is complaining about, if any.
 * Anthropic errors carry no structured field name, so this looks for one of
 * the few parameter names we actually sent. `output_config` without a more
 * specific name means both `effort` and `format`.
 */
function rejectedParams(error, sent) {
  if (error.status !== 400) return []
  const message = `${error.message || ''} ${error.error?.error?.message || error.error?.message || ''}`
  const named = OPTIONAL_PARAMS.filter(p => sent.has(p) && new RegExp(`(^|[^a-z_])${p}([^a-z_]|$)`, 'i').test(message))
  if (named.length) return named
  if (/(^|[^a-z_])output_config([^a-z_]|$)/i.test(message)) return ['effort', 'format'].filter(p => sent.has(p))
  return []
}

/** { capabilities, maxTokens } from the Models API; both null when it cannot be read. */
async function lookupModel(client, model) {
  try {
    const info = await client.models.retrieve(model)
    return { capabilities: info?.capabilities ?? null, maxTokens: Number.isInteger(info?.max_tokens) ? info.max_tokens : null }
  } catch (error) {
    console.warn(`Could not read capabilities for ${model} (${error.message}); optional parameters will be sent and dropped if rejected.`)
    return { capabilities: null, maxTokens: null }
  }
}

/**
 * Decide which optional parameters to send. With capabilities this is exact;
 * without them it is optimistic, and rejections are handled by the retry loop.
 * Returns the set of parameter names plus the thinking configuration to use.
 */
function planOptionalParams(caps, reasoningEffort, omit) {
  const plan = { effort: false, format: false, thinking: null, temperature: true, skipped: [] }

  if (!caps) {
    plan.effort = true
    plan.format = true
  } else {
    plan.effort = Boolean(caps.effort?.supported && caps.effort?.[reasoningEffort]?.supported)
    plan.format = Boolean(caps.structured_outputs?.supported)
    const types = caps.thinking?.supported ? caps.thinking.types || {} : {}
    if (plan.effort && types.adaptive?.supported) {
      plan.thinking = { type: 'adaptive' }
    } else if (!plan.effort && types.enabled?.supported) {
      plan.thinking = { type: 'enabled', budget_tokens: Math.max(MIN_THINKING_BUDGET, THINKING_BUDGET_TOKENS[reasoningEffort]) }
    }
    if (!plan.effort && !plan.thinking) plan.skipped.push('effort')
    if (!plan.format) plan.skipped.push('format')
  }

  for (const name of omit) {
    if (name === 'effort') plan.effort = false
    if (name === 'format') plan.format = false
    if (name === 'thinking') plan.thinking = null
    if (name === 'temperature') plan.temperature = false
  }
  return plan
}

function schemaInstructions(schema) {
  return `\n\nRespond with a single JSON object and nothing else (no prose, no code fences). It must match this JSON schema:\n${JSON.stringify(schema)}`
}

function buildParams({ model, prompt, schema, maxOutputTokens, reasoningEffort, temperature }, plan, modelMaxTokens) {
  const system = plan.format ? prompt.system : prompt.system + schemaInstructions(schema)
  let thinking = plan.thinking
  const requestedTokens = maxOutputTokens + (thinking?.budget_tokens || 0)
  let maxTokens = requestedTokens
  if (modelMaxTokens && requestedTokens > modelMaxTokens) {
    maxTokens = modelMaxTokens
    // Manual thinking must fit alongside the requested review output.
    if (thinking?.type === 'enabled') {
      const availableThinkingTokens = modelMaxTokens - maxOutputTokens
      if (availableThinkingTokens >= MIN_THINKING_BUDGET) {
        thinking = { ...thinking, budget_tokens: availableThinkingTokens }
      } else {
        thinking = null
        maxTokens = Math.min(maxOutputTokens, modelMaxTokens)
      }
    }
    console.warn(`Requested ${requestedTokens} output tokens but ${model} allows at most ${modelMaxTokens}; using ${maxTokens}.`)
  }
  const params = {
    model,
    max_tokens: maxTokens,
    system,
    messages: [{ role: 'user', content: prompt.user }],
  }
  // Thinking fixes the sampling temperature.
  if (thinking) params.thinking = thinking
  else if (plan.temperature) params.temperature = temperature
  if (plan.effort || plan.format) {
    params.output_config = {}
    if (plan.effort) params.output_config.effort = reasoningEffort
    if (plan.format) params.output_config.format = jsonSchemaOutputFormat(schema)
  }
  return params
}

function sentParams(params) {
  const sent = new Set()
  if (params.output_config?.effort) sent.add('effort')
  if (params.output_config?.format) sent.add('format')
  if (params.thinking) sent.add('thinking')
  if ('temperature' in params) sent.add('temperature')
  return sent
}

/** Text output, with a stray ```json fence removed if the model added one. */
function extractText(message) {
  const text = (message.content || [])
    .filter(block => block.type === 'text' && typeof block.text === 'string')
    .map(block => block.text)
    .join('')
    .trim()
  const fenced = text.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/)
  return fenced ? fenced[1] : text
}

function finishOf(message) {
  switch (message.stop_reason) {
    case 'end_turn':
    case 'stop_sequence':
    case null:
    case undefined:
      return { finishReason: 'complete', reason: null }
    case 'max_tokens':
      return { finishReason: 'length', reason: 'max_tokens' }
    case 'refusal': {
      const details = message.stop_details
      const reason = details?.explanation || (details?.category ? `policy category: ${details.category}` : 'no explanation provided')
      return { finishReason: 'refusal', reason }
    }
    default:
      return { finishReason: 'incomplete', reason: message.stop_reason }
  }
}

/** Request options for the report: no prompt, no schema. */
function reportableParams(params) {
  const { system: _system, messages: _messages, output_config, ...rest } = params
  if (output_config) {
    const { format, ...config } = output_config
    rest.output_config = { ...config, ...(format ? { format: 'json_schema' } : {}) }
  }
  return rest
}

export function createAnthropicProvider({ apiKey }) {
  const client = new Anthropic({ apiKey })
  let modelInfo

  return {
    name: 'anthropic',

    async generateReview(request) {
      if (modelInfo === undefined) modelInfo = await lookupModel(client, request.model)
      const omit = new Set(request.omit || [])
      for (;;) {
        const plan = planOptionalParams(modelInfo.capabilities, request.reasoningEffort, omit)
        const params = buildParams(request, plan, modelInfo.maxTokens)
        try {
          const message = await client.messages.create(params, { timeout: REQUEST_TIMEOUT_MS })
          return {
            text: extractText(message),
            ...finishOf(message),
            outputTokenLimit: params.max_tokens,
            usedParams: reportableParams(params),
            removedParams: [...omit],
            skippedParams: plan.skipped.filter(p => !omit.has(p)),
            usage: message.usage ?? null,
            raw: message,
          }
        } catch (error) {
          const rejected = rejectedParams(error, sentParams(params)).filter(p => !omit.has(p))
          if (!rejected.length) throw error
          console.warn(`Model rejected "${rejected.join('", "')}"; retrying without it.`)
          for (const p of rejected) omit.add(p)
        }
      }
    },
  }
}
