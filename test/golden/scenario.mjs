// The fixed scenario behind the golden request files. Keep it stable: any
// edit here changes the goldens and must be re-captured deliberately.
import { addedFile, modifiedFile, openaiReview, anthropicReview } from '../helpers/fixtures.mjs'

/** @param {'openai'|'anthropic'} provider which reply queue to populate */
export function goldenScenario(provider = 'openai') {
  return {
    pr: { title: 'Add user lookup endpoint', body: 'Adds GET /users/:id.\n\nFixes #12.' },
    files: [
      addedFile('src/users.js', [
        "const users = require('./db')",
        'module.exports = (req, res) => {',
        '  const user = users.find(u => u.id === req.params.id)',
        '  res.json({ name: user.name })',
        '}',
      ]),
      modifiedFile('src/routes.js', 3, 3, ["app.get('/health', health)", "+app.get('/users/:id', require('./users'))"]),
      addedFile('.env', ['API_KEY=AKIAIOSFODNN7EXAMPLE']),
    ],
    [provider]: [provider === 'anthropic' ? anthropicReview() : openaiReview()],
  }
}

export const goldenInputs = {
  ai_model: 'gpt-golden',
  max_output_tokens: '4321',
  reasoning_effort: 'low',
  review_instructions: 'Routes receive validated params.\nNever flag missing tests.',
}

/** Same inputs, on a Claude model (routes to Anthropic by name). */
export const goldenAnthropicInputs = { ...goldenInputs, ai_model: 'claude-golden' }
