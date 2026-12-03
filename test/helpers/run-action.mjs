// Runs the action exactly as the GitHub Actions runner would: as a separate
// Node process, configured through INPUT_* environment variables (with the
// defaults declared in action.yml), an event payload file, and a workspace dir.
//
// ACTION_ENTRY=src  (default) runs src/review.js
// ACTION_ENTRY=dist            runs the committed dist/index.js bundle
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import yaml from 'js-yaml'

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..')
// `--import` takes a URL, not a path: a Windows path such as C:\... would be
// read as a URL scheme (ERR_UNSUPPORTED_ESM_URL_SCHEME).
const PRELOAD = pathToFileURL(path.join(ROOT, 'test', 'helpers', 'redirect-github.mjs')).href

export const ENTRY = process.env.ACTION_ENTRY === 'dist' ? 'dist' : 'src'
const ENTRY_FILE = ENTRY === 'dist' ? path.join(ROOT, 'dist', 'index.js') : path.join(ROOT, 'src', 'review.js')

/** Defaults declared in action.yml, as the runner would inject them. */
export function actionDefaults() {
  const action = yaml.load(fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8'))
  const env = {}
  for (const [name, spec] of Object.entries(action.inputs || {})) {
    if (spec && spec.default !== undefined) env[inputEnvName(name)] = String(spec.default)
  }
  return env
}

export const inputEnvName = name => `INPUT_${name.replace(/ /g, '_').toUpperCase()}`

const createdDirs = []
process.on('exit', () => {
  if (process.env.KEEP_TEST_TMP === '1') return
  for (const dir of createdDirs) {
    try {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 })
    } catch {
      // Best effort (Windows can briefly hold file locks); leftovers live in the OS temp dir.
    }
  }
})

/** A temp dir removed when the test process exits (set KEEP_TEST_TMP=1 to inspect it). */
export function tempDir(prefix = 'ai-review-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix))
  createdDirs.push(dir)
  return dir
}

/**
 * The host environment minus anything that could influence the action:
 * real GitHub runner variables, action inputs, model credentials, harness
 * settings. Everything else (PATH, HOME, SystemRoot, proxies, ...) is inherited
 * so Node and git work on every platform.
 */
const STRIPPED_PREFIXES = ['GITHUB_', 'INPUT_', 'OPENAI_', 'ANTHROPIC_', 'RUNNER_', 'ACTIONS_', 'MOCK_']
const STRIPPED_NAMES = new Set(['CI', 'ALLOW_REAL_HOSTS', 'STRICT_KNOWN_ISSUES', 'BASE_REF', 'PR_NUMBER', 'NODE_OPTIONS'])
function baseEnv() {
  return Object.fromEntries(
    Object.entries(process.env).filter(
      ([k]) => !STRIPPED_NAMES.has(k.toUpperCase()) && !STRIPPED_PREFIXES.some(p => k.toUpperCase().startsWith(p)),
    ),
  )
}

/**
 * @param {object} opts
 * @param {object}  opts.mock         result of startMockApi()
 * @param {object} [opts.inputs]      action inputs by name, e.g. { fail_on_severity: '["critical"]' }.
 *                                    Set a value to `undefined` to remove that input entirely.
 * @param {object} [opts.env]         extra/overriding environment variables
 * @param {object|null} [opts.event]  GitHub event payload (null = no event file)
 * @param {string[]} [opts.args]      extra CLI args (e.g. ['--local'])
 * @param {string} [opts.cwd]
 * @param {number} [opts.timeoutMs]
 * @param {boolean} [opts.realOpenAI]  use the real OpenAI API (evaluation only): takes
 *                                    OPENAI_API_KEY / OPENAI_BASE_URL from the parent env
 * @param {boolean} [opts.realAnthropic] use the real Anthropic API (evaluation only): takes
 *                                    ANTHROPIC_API_KEY / ANTHROPIC_BASE_URL from the parent env
 */
export async function runAction({
  mock,
  inputs = {},
  env = {},
  event = { pull_request: { number: 42 } },
  args = [],
  cwd,
  timeoutMs = 30000,
  realOpenAI = false,
  realAnthropic = false,
} = {}) {
  const workspace = tempDir()
  const runnerTemp = tempDir('ai-review-runner-')
  const eventPath = path.join(runnerTemp, 'event.json')
  const outputPath = path.join(runnerTemp, 'github_output')
  const summaryPath = path.join(runnerTemp, 'step_summary.md')
  fs.writeFileSync(outputPath, '')
  fs.writeFileSync(summaryPath, '')

  const isLocal = args.includes('--local')
  const childEnv = {
    ...baseEnv(),
    ...(isLocal ? {} : actionDefaults()),
    ...(isLocal
      ? {}
      : {
          [inputEnvName('github_token')]: 'ghs_testtoken',
          [inputEnvName('openai_api_key')]: 'sk-test-key',
          [inputEnvName('anthropic_api_key')]: 'sk-ant-test-key',
          GITHUB_ACTIONS: 'true',
          GITHUB_REPOSITORY: 'acme/widgets',
          GITHUB_REF: 'refs/pull/42/merge',
          GITHUB_WORKSPACE: workspace,
          GITHUB_OUTPUT: outputPath,
          GITHUB_STEP_SUMMARY: summaryPath,
        }),
    OPENAI_BASE_URL: `${mock.baseUrl}/v1`,
    ANTHROPIC_BASE_URL: mock.baseUrl,
    MOCK_GITHUB_API_URL: mock.baseUrl,
  }
  if (realOpenAI) {
    if (!process.env.OPENAI_API_KEY) throw new Error('realOpenAI requires OPENAI_API_KEY')
    const base = process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1'
    childEnv.OPENAI_BASE_URL = base
    childEnv.ALLOW_REAL_HOSTS = new URL(base).host
    childEnv.OPENAI_API_KEY = process.env.OPENAI_API_KEY
    if (!isLocal) childEnv[inputEnvName('openai_api_key')] = process.env.OPENAI_API_KEY
  }
  if (realAnthropic) {
    if (!process.env.ANTHROPIC_API_KEY) throw new Error('realAnthropic requires ANTHROPIC_API_KEY')
    const base = process.env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com'
    childEnv.ANTHROPIC_BASE_URL = base
    childEnv.ALLOW_REAL_HOSTS = [childEnv.ALLOW_REAL_HOSTS, new URL(base).host].filter(Boolean).join(',')
    childEnv.ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY
    if (!isLocal) childEnv[inputEnvName('anthropic_api_key')] = process.env.ANTHROPIC_API_KEY
  }
  if (!isLocal && event !== null) {
    fs.writeFileSync(eventPath, JSON.stringify(event))
    childEnv.GITHUB_EVENT_PATH = eventPath
  }
  for (const [name, value] of Object.entries(inputs)) {
    if (value === undefined) delete childEnv[inputEnvName(name)]
    else childEnv[inputEnvName(name)] = String(value)
  }
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) delete childEnv[key]
    else childEnv[key] = String(value)
  }

  const child = spawn(process.execPath, ['--import', PRELOAD, ENTRY_FILE, ...args], {
    cwd: cwd || workspace,
    env: childEnv,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', d => (stdout += d))
  child.stderr.on('data', d => (stderr += d))

  let timedOut = false
  const timer = setTimeout(() => {
    timedOut = true
    child.kill('SIGKILL')
  }, timeoutMs)
  const code = await new Promise(resolve => child.on('close', resolve))
  clearTimeout(timer)
  if (timedOut) throw new Error(`action timed out after ${timeoutMs}ms\nstdout:\n${stdout}\nstderr:\n${stderr}`)

  const reportDir = isLocal ? cwd : workspace
  const reportFiles = reportDir
    ? fs.readdirSync(reportDir).filter(f => /^ai-review-report-.*\.json$/.test(f))
    : []
  const reportPath = reportFiles.length ? path.join(reportDir, reportFiles[0]) : null
  const report = reportPath ? JSON.parse(fs.readFileSync(reportPath, 'utf8')) : null

  return {
    code,
    stdout,
    stderr,
    output: stdout + stderr,
    workspace,
    report,
    reportPath,
    reportFiles,
    githubOutput: fs.readFileSync(outputPath, 'utf8'),
    stepSummary: fs.readFileSync(summaryPath, 'utf8'),
  }
}

/**
 * Convenience wrapper: start a mock with `scenario`, run the action, close the mock.
 * Returns the run result plus the mock (whose recorded requests remain readable).
 */
export async function runScenario(scenario, runOpts = {}) {
  const { startMockApi } = await import('./mock-api.mjs')
  const mock = await startMockApi(scenario)
  try {
    const result = await runAction({ mock, ...runOpts })
    return { ...result, mock }
  } finally {
    await mock.close()
  }
}

/** The full prompt text the action sent on its first model call (either provider). */
export function promptOf(mock, callIndex = 0) {
  const call = mock.modelCalls()[callIndex]
  if (!call) return null
  const parts = []
  if (call.instructions) parts.push(call.instructions)
  if (call.input !== undefined) parts.push(typeof call.input === 'string' ? call.input : JSON.stringify(call.input))
  if (call.system !== undefined) parts.push(typeof call.system === 'string' ? call.system : JSON.stringify(call.system))
  for (const message of call.messages || []) {
    parts.push(typeof message.content === 'string' ? message.content : JSON.stringify(message.content))
  }
  return parts.join('\n')
}

/** Everything the action sent to the model provider across all calls (to check nothing leaks). */
export function everythingSentToModel(mock) {
  return mock.modelCalls().map(c => JSON.stringify(c)).join('\n')
}
