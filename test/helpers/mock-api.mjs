// In-process mock of the HTTP APIs the action depends on:
//   * GitHub REST (pulls, pull files, issue comments, reviews)
//   * OpenAI Responses API (POST /v1/responses)
//   * Anthropic Messages API (POST /v1/messages) and Models API (GET /v1/models/:id)
//
// Every request is recorded so tests can assert on exactly what the action
// sent (the prompt, the comment body, pagination parameters, ...).
import http from 'node:http'

/**
 * @param {object} scenario
 * @param {object}   [scenario.pr]        pulls.get payload (merged over defaults)
 * @param {object[]} [scenario.files]     pulls.listFiles payload (paginated by the mock)
 * @param {object[]} [scenario.comments]  existing issue comments
 * @param {object} [scenario.githubUser] identity for a user token, when supplied
 * @param {Array<object|Function>} [scenario.openai]
 *        Queue of OpenAI replies, consumed one per call. Each entry is either
 *        `{ status, body }` or `(requestBody) => ({ status, body })`.
 *        Helpers in fixtures.mjs build these.
 * @param {Array<object|Function>} [scenario.anthropic]
 *        Queue of Anthropic Messages API replies, same shape as `openai`.
 * @param {object|Function} [scenario.anthropicModel]
 *        Reply for GET /v1/models/:id: a ModelInfo body, `{ status, body }`, or a
 *        function of the model id. Defaults to a model supporting every capability.
 */
export async function startMockApi(scenario = {}) {
  const { anthropicModel: modelInfo } = await import('./fixtures-anthropic.mjs')
  const state = {
    pr: {
      number: 42,
      title: 'Test PR',
      body: 'Test PR description',
      changed_files: (scenario.files || []).length,
      head: { sha: 'headsha000000000000000000000000000000000' },
      base: { sha: 'basesha000000000000000000000000000000000' },
      ...(scenario.pr || {}),
    },
    files: scenario.files || [],
    comments: (scenario.comments || []).map(c => ({ ...c })),
    openaiQueue: [...(scenario.openai || [])],
    anthropicQueue: [...(scenario.anthropic || [])],
    anthropicModel: scenario.anthropicModel === undefined ? modelInfo() : scenario.anthropicModel,
    requests: [],
    nextCommentId: 9000,
  }

  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const raw = Buffer.concat(chunks).toString('utf8')
    let body = null
    try {
      body = raw ? JSON.parse(raw) : null
    } catch {
      body = raw
    }
    const url = new URL(req.url, 'http://localhost')
    const record = { method: req.method, path: url.pathname, query: Object.fromEntries(url.searchParams), body }
    state.requests.push(record)

    const send = (status, payload, headers = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(payload === undefined ? '' : JSON.stringify(payload))
    }
    const paginate = items => {
      const perPage = Number(url.searchParams.get('per_page') || 30)
      const page = Number(url.searchParams.get('page') || 1)
      const slice = items.slice((page - 1) * perPage, page * perPage)
      const headers = {}
      if (page * perPage < items.length) {
        const next = new URL(url)
        next.searchParams.set('page', String(page + 1))
        headers.link = `<http://${req.headers.host}${next.pathname}${next.search}>; rel="next"`
      }
      send(200, slice, headers)
    }

    let m
    if (req.method === 'POST' && url.pathname === '/v1/responses') {
      const next = state.openaiQueue.shift()
      if (!next) return send(500, { error: { message: 'mock: OpenAI reply queue exhausted' } })
      const reply = typeof next === 'function' ? next(body) : next
      return send(reply.status ?? 200, reply.body, reply.headers)
    }
    if (req.method === 'POST' && url.pathname === '/v1/messages') {
      const next = state.anthropicQueue.shift()
      if (!next) return send(500, { type: 'error', error: { type: 'api_error', message: 'mock: Anthropic reply queue exhausted' } })
      const reply = typeof next === 'function' ? next(body) : next
      return send(reply.status ?? 200, reply.body, reply.headers)
    }
    if (req.method === 'GET' && (m = url.pathname.match(/^\/v1\/models\/([^/]+)$/))) {
      const modelId = decodeURIComponent(m[1])
      const reply = typeof state.anthropicModel === 'function' ? state.anthropicModel(modelId) : state.anthropicModel
      if (reply && 'body' in reply && 'status' in reply) return send(reply.status, reply.body)
      return send(200, { ...reply, id: modelId })
    }
    if (req.method === 'GET' && (m = url.pathname.match(/^\/repos\/[^/]+\/[^/]+\/pulls\/(\d+)$/))) {
      return send(200, state.pr)
    }
    if (req.method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/files$/.test(url.pathname)) {
      return paginate(state.files)
    }
    if (req.method === 'GET' && /^\/repos\/[^/]+\/[^/]+\/issues\/\d+\/comments$/.test(url.pathname)) {
      return paginate(state.comments)
    }
    if (req.method === 'GET' && url.pathname === '/user') {
      if (scenario.githubUser) return send(200, scenario.githubUser)
      return send(403, { message: 'Resource not accessible by integration' })
    }
    if (req.method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/issues\/\d+\/comments$/.test(url.pathname)) {
      const comment = { id: state.nextCommentId++, body: body.body, user: { login: 'github-actions[bot]', type: 'Bot' } }
      state.comments.push(comment)
      return send(201, comment)
    }
    if (req.method === 'PATCH' && (m = url.pathname.match(/^\/repos\/[^/]+\/[^/]+\/issues\/comments\/(\d+)$/))) {
      const comment = state.comments.find(c => c.id === Number(m[1]))
      if (!comment) return send(404, { message: 'Not Found' })
      comment.body = body.body
      return send(200, comment)
    }
    if (req.method === 'POST' && /^\/repos\/[^/]+\/[^/]+\/pulls\/\d+\/reviews$/.test(url.pathname)) {
      return send(200, { id: 1 })
    }
    return send(404, { message: `mock: no route for ${req.method} ${url.pathname}` })
  })

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address()
  const baseUrl = `http://127.0.0.1:${port}`

  return {
    baseUrl,
    state,
    /** All recorded requests, optionally filtered. */
    requests: (filter = () => true) => state.requests.filter(filter),
    /** Parsed bodies of every POST /v1/responses call. */
    openaiCalls: () => state.requests.filter(r => r.path === '/v1/responses').map(r => r.body),
    /** Parsed bodies of every POST /v1/messages call. */
    anthropicCalls: () => state.requests.filter(r => r.path === '/v1/messages').map(r => r.body),
    /** Model ids looked up through GET /v1/models/:id. */
    modelLookups: () => state.requests.filter(r => r.method === 'GET' && r.path.startsWith('/v1/models/')).map(r => decodeURIComponent(r.path.slice('/v1/models/'.length))),
    /** Parsed bodies of every model call, whichever provider made them. */
    modelCalls: () => state.requests.filter(r => r.path === '/v1/responses' || r.path === '/v1/messages').map(r => r.body),
    /** Comment bodies written (created or updated) during the run. */
    commentWrites: () =>
      state.requests
        .filter(r => (r.method === 'POST' && /\/issues\/\d+\/comments$/.test(r.path)) || r.method === 'PATCH')
        .map(r => ({ method: r.method, path: r.path, body: r.body.body })),
    close: () => new Promise(resolve => server.close(resolve)),
  }
}
