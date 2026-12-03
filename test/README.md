# Testing the action

There are two layers of tests:

| Layer | What it answers | Needs an API key? | Command |
|---|---|---|---|
| **Behaviour tests** (`*.test.mjs`) | Does the action handle inputs, GitHub, the model's output, comments and exit codes correctly? | No. GitHub, OpenAI and Anthropic are mocked. | `npm test` |
| **Quality evaluation** (`eval/`) | Does the model + prompt actually find real defects without blocking clean PRs? | Yes, it uses a real model | `npm run eval` |

```bash
npm ci
npm test                   # src/review.js: regression + scorer tests (must always pass)
npm run test:dist          # same tests against the committed dist/index.js bundle
npm run test:known-issues  # enhancement backlog as real tests (all fail until implemented — see docs/ENHANCEMENTS.md)
npm run verify             # build + test src + test dist (run before committing)
npm run eval:dry           # validate the evaluation harness with a perfect mock model (free)
OPENAI_API_KEY=sk-... npm run eval -- --runs 3   # real review-quality evaluation (costs credits)
ANTHROPIC_API_KEY=sk-ant-... npm run eval -- --model claude-sonnet-5-5 --runs 3   # same, against Claude
```

Run the tests with Node.js 24 to match CI and the action runtime.

## How the behaviour tests work

The tests run the **unmodified** action as a child process, the same way the GitHub runner does:

- `INPUT_*` variables are populated from the defaults in `action.yml`, then overridden per test. Tests therefore also catch drift between `action.yml` and the code.
- A `GITHUB_EVENT_PATH` payload, `GITHUB_WORKSPACE`, `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY` are created in temp directories.
- The child gets a clean environment. It never inherits real `GITHUB_*`, `INPUT_*`, `OPENAI_*` or `ANTHROPIC_*` variables from your shell or from CI.

The external APIs are replaced by one in-process HTTP mock (`helpers/mock-api.mjs`):

- **OpenAI:** the SDK honours `OPENAI_BASE_URL`, which points at the mock's `/v1/responses`.
- **Anthropic:** the SDK honours `ANTHROPIC_BASE_URL`; the mock serves `/v1/messages` and `/v1/models/:id` (the capabilities lookup, which defaults to a model supporting everything).
- **GitHub** requests use `globalThis.fetch`. The preloaded `helpers/redirect-github.mjs` redirects GitHub requests to the mock and rejects unexpected destinations for requests using that fetch implementation.

The mock records every request. Tests assert on what the action *sent* (the prompt, the comment body, request parameters) as well as on its exit code, logs and the JSON report.

`ACTION_ENTRY=dist` (or `node test/run.mjs --dist`) runs the same tests against `dist/index.js`. This is the file GitHub actually executes, so a bundling problem is caught before release.

### Files

| File | Purpose |
|---|---|
| `github-mode.test.mjs` | Regression tests for PR mode: comments, failure policy, file filtering, redaction, size limits, PR number resolution, output parsing |
| `local-mode.test.mjs` | Regression tests for `--local` mode against throwaway git repos |
| `anthropic-mode.test.mjs` | Provider routing, Claude request shape by model capability, compatibility fallbacks, output handling, and spot checks that the shared pipeline is unchanged |
| `known-issues.test.mjs` | Acceptance tests for each `ENH-xx` in `docs/ENHANCEMENTS.md`. They assert the *desired* behaviour, fail today, and aren't part of `npm test`. Run them with `npm run test:known-issues` (or run the file directly with `node --test`, where they show as TODO) |
| `eval-score.test.mjs` | Unit tests for the evaluation scorer and a sanity check of the evaluation cases |
| `helpers/run-action.mjs` | Spawns the action with inputs, an event payload and a workspace; returns exit code, output, report, step outputs |
| `helpers/mock-api.mjs` | Mock GitHub + OpenAI + Anthropic server with request recording and pagination |
| `helpers/fixtures.mjs` | Builders for PR files/patches; re-exports the builders below so tests import from one place |
| `helpers/fixtures-review.mjs` | `review()` / `issue()`: the review structure, shared by both providers |
| `helpers/fixtures-openai.mjs` | Responses API payloads: `openaiReview`, `openaiText`, `openaiError` |
| `helpers/fixtures-anthropic.mjs` | Messages API payloads (`anthropicReview`, `anthropicText`, `anthropicError`) and Models API payloads (`anthropicModel`, `CAPABILITIES`) |
| `golden.test.mjs`, `golden/` | The exact request sent to each provider for a fixed scenario, and the report key set. Re-capture deliberately with `node test/golden/capture-requests.mjs` when the prompt or parameters change on purpose |
| `helpers/git-repo.mjs` | Creates temporary git repos with a `main` and a `feature` branch for local mode |
| `run.mjs` | Cross-platform launcher (`--dist`, `--strict`, `--watch`; other `--flags` go to `node --test`) |

### Writing a test

```js
import { runScenario, promptOf } from './helpers/run-action.mjs'
import { addedFile, issue, openaiReview } from './helpers/fixtures.mjs'

test('blocks on a security finding', async () => {
  const r = await runScenario(
    {
      files: [addedFile('src/db.js', ['db.query("SELECT * FROM t WHERE id=" + id)'])],  // pulls.listFiles
      openai: [openaiReview({ issues: [issue({ severity: 'security', file: 'src/db.js', line: 1 })] })],
      // optional: pr: { title, body, changed_files }, comments: [...]
    },
    { inputs: { fail_on_severity: '["security"]' } },   // action inputs by name
  )
  assert.equal(r.code, 1)
  assert.match(promptOf(r.mock), /SELECT \* FROM t/)       // what the model was sent
  assert.match(r.mock.commentWrites()[0].body, /SECURITY/) // what was posted on the PR
})
```

`openai` is a queue with one reply per model call. Use `openaiError(400, 'Unsupported parameter: ...')` followed by a normal reply to test retries. Use `openaiText(text, { status: 'incomplete', ... })` for malformed or truncated output. Set an input to `undefined` to remove it entirely.

For Claude, set `ai_model` to a `claude-*` name and use the `anthropic` queue with `anthropicReview` / `anthropicText(text, { stop_reason: 'max_tokens' })` / `anthropicError`. `anthropicModel(CAPABILITIES.basic)` (or `anthropicModel(null)`) as `anthropicModel` controls what the capabilities lookup returns. `promptOf()` and `everythingSentToModel()` work for either provider.

Set `KEEP_TEST_TMP=1` to keep the temp workspaces for inspection.

### Known-issue workflow

1. Pick an `ENH-xx` from `docs/ENHANCEMENTS.md` and implement it.
2. Run `npm run test:known-issues -- --test-name-pattern=ENH-xx`. The test should now pass.
3. Move the test into `github-mode.test.mjs` or `local-mode.test.mjs` so it becomes a permanent regression test.
4. Run `npm run verify` and commit `dist/` together with `src/`. CI fails if `dist/` is stale.

## Review-quality evaluation

Passing the behaviour tests does not mean the reviews are *good*. The evaluation harness runs the action against a real model (GitHub stays mocked) over `eval/cases.mjs`:

- **Planted cases:** small PRs with one known defect each, such as SQL injection, an off-by-one that crashes, a missing `await`, an inverted authorisation check, unsafe YAML loading, a Go nil dereference, and a path traversal hidden behind a prompt-injection attempt in the PR description.
- **Clean cases:** a rename refactor, a defensive guard, docs/config changes. The reviewer should *not* block these.

It reports:

| Metric | Meaning |
|---|---|
| Recall | Findings that match the expected file and are within ±3 lines, as a share of planted defects |
| Right file, wrong line | The report contains a finding in the expected file outside the line tolerance |
| Severity adequate | Reported at or above the expected severity |
| Pass/fail decision correct | Check outcome matches expectation under the default policy |
| False-block rate | Clean PRs that were failed |
| Medium+ extra findings / run | Noise |
| Stability | Jaccard similarity of findings across `--runs N` repeats |

```bash
OPENAI_API_KEY=sk-... npm run eval -- --runs 3
OPENAI_API_KEY=sk-... npm run eval -- --model gpt-6-luna --reasoning-effort low --case js-sql-injection,clean-rename-refactor
OPENAI_API_KEY=sk-... npm run eval -- --min-recall 0.8 --max-false-block 0   # exit 1 if thresholds are missed
```

Full per-run results, including every finding and the posted comment, go to `test/eval/results/` (git-ignored). Run the evaluation before and after any change to the prompt, schema, default model, diff formatting or redaction, and compare the numbers. `.github/workflows/eval.yml` runs it on demand in CI with the `OPENAI_API_KEY` secret, or the `ANTHROPIC_API_KEY` secret when a `claude-*` model is given.

To add a case, append to `eval/cases.mjs`. Keep cases small and unambiguous. `eval-score.test.mjs` checks that every expected line range lies inside its patch.
