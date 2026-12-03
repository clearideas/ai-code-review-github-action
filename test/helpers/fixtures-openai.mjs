// Builders for OpenAI Responses API payloads (POST /v1/responses).
import { review } from './fixtures-review.mjs'

/** A Responses API payload wrapping `text` as the assistant's output_text. */
export function responsesBody(text, { status = 'completed', incomplete_details = null, model = 'gpt-mock' } = {}) {
  return {
    id: 'resp_mock',
    object: 'response',
    created_at: 1700000000,
    status,
    incomplete_details,
    model,
    output: [
      {
        type: 'message',
        id: 'msg_mock',
        status: status === 'completed' ? 'completed' : 'incomplete',
        role: 'assistant',
        content: [{ type: 'output_text', text, annotations: [] }],
      },
    ],
    usage: { input_tokens: 1000, output_tokens: 200, total_tokens: 1200 },
  }
}

/** OpenAI reply: a successful structured review. */
export const openaiReview = r => ({ status: 200, body: responsesBody(JSON.stringify(review(r))) })

/** OpenAI reply: arbitrary output text (e.g. legacy plain-text format or broken JSON). */
export const openaiText = (text, opts) => ({ status: 200, body: responsesBody(text, opts) })

/** OpenAI reply: an API error such as "Unsupported parameter". */
export function openaiError(status, message, { param = null, code = null, type = 'invalid_request_error' } = {}) {
  return { status, body: { error: { message, type, param, code } } }
}
