// Preloaded into the action process with `node --import`.
//
// Octokit resolves `globalThis.fetch` at request time, so wrapping it here lets
// the *unmodified* action (src/review.js or the dist/index.js bundle) talk to
// the in-process mock server instead of api.github.com.
//
// This hook rejects unexpected global fetch destinations. The evaluation
// harness (test/eval) opts in to real model calls via ALLOW_REAL_HOSTS.
const mockBase = process.env.MOCK_GITHUB_API_URL
if (!mockBase) throw new Error('redirect-github.mjs requires MOCK_GITHUB_API_URL')
const allowedHosts = (process.env.ALLOW_REAL_HOSTS || '').split(',').map(h => h.trim()).filter(Boolean)

const realFetch = globalThis.fetch

globalThis.fetch = async (input, init) => {
  const url = typeof input === 'string' || input instanceof URL ? String(input) : input.url
  if (url.startsWith('https://api.github.com')) {
    return realFetch(url.replace('https://api.github.com', mockBase), init)
  }
  if (url.startsWith(mockBase)) return realFetch(input, init)
  if (allowedHosts.includes(new URL(url).host)) return realFetch(input, init)
  throw new Error(`[test harness] blocked unexpected outbound request to ${url}`)
}
