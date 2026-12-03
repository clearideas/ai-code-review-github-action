// Builders for Anthropic Messages API payloads (POST /v1/messages) and the
// Models API (GET /v1/models/:id) the provider uses to read capabilities.
import { review } from './fixtures-review.mjs'

/** A Messages API payload with `text` as the assistant's text block. */
export function messagesBody(text, { stop_reason = 'end_turn', stop_details = null, model = 'claude-mock', thinking = null } = {}) {
  const content = []
  if (thinking) content.push({ type: 'thinking', thinking, signature: 'sig_mock' })
  content.push({ type: 'text', text })
  return {
    id: 'msg_mock',
    type: 'message',
    role: 'assistant',
    model,
    content,
    stop_reason,
    stop_sequence: null,
    stop_details,
    usage: { input_tokens: 1000, output_tokens: 200 },
  }
}

/** Anthropic reply: a successful structured review. */
export const anthropicReview = r => ({ status: 200, body: messagesBody(JSON.stringify(review(r))) })

/** Anthropic reply: arbitrary output text (e.g. legacy plain-text format or broken JSON). */
export const anthropicText = (text, opts) => ({ status: 200, body: messagesBody(text, opts) })

/** Anthropic reply: an API error. Anthropic errors name no parameter; only the message does. */
export function anthropicError(status, message, { type = 'invalid_request_error' } = {}) {
  return { status, body: { type: 'error', error: { type, message }, request_id: 'req_mock' } }
}

const yes = { supported: true }
const no = { supported: false }

/**
 * A Models API payload. By default every capability the provider looks at is
 * supported; pass overrides such as `{ effort: no, thinking: { supported: false } }`
 * or `capabilities: null` for a model that reports nothing.
 */
export function anthropicModel(capabilities = {}, { id = 'claude-mock', max_tokens = null } = {}) {
  const caps =
    capabilities === null
      ? null
      : {
          effort: { supported: true, low: yes, medium: yes, high: yes, max: yes },
          structured_outputs: yes,
          thinking: { supported: true, types: { adaptive: yes, enabled: yes, disabled: yes, between_tools: yes } },
          ...capabilities,
        }
  return {
    id,
    type: 'model',
    display_name: 'Claude Mock',
    created_at: '2025-01-01T00:00:00Z',
    lifecycle: 'active',
    max_tokens,
    capabilities: caps,
  }
}

/** Capability shapes for common model generations. */
export const CAPABILITIES = {
  /** Effort levels plus adaptive thinking and structured output. */
  current: {},
  /** Manual thinking budgets only, no effort parameter, structured output available. */
  manualThinking: { effort: { supported: false, low: no, medium: no, high: no, max: no }, thinking: { supported: true, types: { adaptive: no, enabled: yes, disabled: yes, between_tools: no } } },
  /** No reasoning controls and no structured output at all. */
  basic: { effort: { supported: false, low: no, medium: no, high: no, max: no }, structured_outputs: no, thinking: { supported: false, types: { adaptive: no, enabled: no, disabled: yes, between_tools: no } } },
}
