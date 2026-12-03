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
const mockOrigin = new URL(mockBase).origin
const allowedHosts = (process.env.ALLOW_REAL_HOSTS || '').split(',').map(h => h.trim()).filter(Boolean)

const realFetch = globalThis.fetch

globalThis.fetch = async (input, init) => {
  const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
  if (url.origin === 'https://api.github.com') {
    const redirected = new URL(mockOrigin)
    redirected.pathname = url.pathname
    redirected.search = url.search
    return realFetch(redirected, init)
  }
  if (url.origin === mockOrigin || allowedHosts.includes(url.host)) return realFetch(input, init)
  throw new Error(`[test harness] blocked unexpected outbound request to ${url.origin}`)
}
