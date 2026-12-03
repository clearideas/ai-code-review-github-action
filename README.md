# AI Code Review Action

Automated AI-powered code review for GitHub pull requests, using OpenAI GPT or Anthropic Claude models.

## Features

- 🤖 AI-powered code analysis with OpenAI (Responses API) or Anthropic (Messages API) models
- 🔒 Secure handling of sensitive files and data
- 📊 Configurable severity levels and failure conditions
- 💬 Automatic PR comments with findings
- 📋 JSON artifacts for audit trails
- 🖥️ Local review mode for pre-push validation with stdout JSON output
- 🎯 More stable reruns with deterministic review settings and completeness guidance
- 🧱 Structured JSON output from the Responses API for reliable parsing
- 📚 Repository-specific review instructions through a workflow input
- ✨ **NEW in v1.4.0:** Anthropic Claude models: set `ai_model` to a `claude-*` model and provide `anthropic_api_key`
- ✨ **NEW in v1.2.0:** Refined AI prompt reduces false positives and improves severity classification
- ✨ **NEW in v1.1.0:** Robust plain-text parsing eliminates JSON encoding issues


## Usage

These examples use the `v1.4.0` tag and work once that release is published. Add the workflow to `.github/workflows/ai-code-review.yml`.

```yaml
name: AI Code Review

on:
  pull_request:
    types: [opened, reopened, synchronize, edited]

permissions:
  contents: read
  pull-requests: write

jobs:
  review:
    if: ${{ github.event.pull_request.head.repo.full_name == github.repository }}
    runs-on: ubuntu-latest
    steps:
      - name: AI Code Review
        uses: clearideas/ai-code-review-github-action@v1.4.0
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          openai_api_key: ${{ secrets.OPENAI_API_KEY }}
          # Optional customization:
          ai_model: 'gpt-6-luna'
          max_diff_chars: '180000'
          max_review_files: '100'
          max_output_tokens: '6000'
          reasoning_effort: 'medium'
          fail_on_severity: '["high","critical","security"]'
          review_instructions: |
            Project-specific context for this repository.
      
      # Optional: Upload the detailed JSON report as an artifact
      - name: Upload AI Review Report
        if: always()  # Upload even if the review fails
        uses: actions/upload-artifact@v4
        with:
          name: ai-review-report
          path: ai-review-report-*.json
```

### Using an Anthropic (Claude) model

Any `claude-*` model is sent to Anthropic automatically; provide `anthropic_api_key` instead of `openai_api_key`:

```yaml
      - name: AI Code Review
        uses: clearideas/ai-code-review-github-action@v1.4.0
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          ai_model: 'claude-sonnet-5-5'
```

Only the key for the provider in use is required. If both keys are configured, the model name still decides which provider is called. Set `ai_provider` explicitly (`openai` or `anthropic`) only when the model name does not follow the usual naming, for example behind a gateway that aliases models.

`reasoning_effort` and `max_output_tokens` apply to both providers. The action reads Claude's capabilities from Anthropic's Models API and uses the supported effort level or an extended-thinking budget of up to approximately 2k, 6k, or 16k tokens for low, medium, or high. When a model caps the combined budget, the action reserves room for review output first. It uses JSON-schema output where supported.

### Version Options

Pin workflows to a published version tag or commit SHA. Pushing a version tag triggers the release workflow.

## Local Review

Run the same reviewer locally before pushing:

```bash
npm run review:local
```

Requirements:

- `OPENAI_API_KEY` (or `ANTHROPIC_API_KEY` when reviewing with a Claude model) must be set in your shell
- Node.js 24
- the current directory must be a git repository

Optional environment variables:

- `BASE_REF` - base ref for the diff range, defaults to `origin/main`
- `INPUT_AI_MODEL` sets the model. For example, run `INPUT_AI_MODEL=claude-sonnet-5-5 npm run review:local`.
- `GIT_MAX_BUFFER_BYTES` sets the local Git subprocess buffer and defaults to 64 MiB.

The local run writes the same JSON report artifact to the repo root and exits non-zero when blocking severities are found.
It also prints the JSON report to stdout between `AI_REVIEW_JSON_START` and `AI_REVIEW_JSON_END` markers for easy agent/tool consumption.

## Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `github_token` | GitHub token for API access | Yes | - |
| `openai_api_key` | OpenAI API key | When using an OpenAI model | - |
| `anthropic_api_key` | Anthropic API key | When using a Claude model | - |
| `ai_provider` | `openai` or `anthropic`; when empty, `claude-*` models use Anthropic and everything else OpenAI | No | auto |
| `ai_model` | Review model, such as `gpt-6-luna` or `claude-sonnet-5-5` | No | `gpt-6-luna` |
| `max_diff_chars` | Max characters in diff | No | `180000` |
| `max_review_files` | Max changed files to fetch from the PR | No | `100` |
| `max_output_tokens` | Max model output tokens for the review | No | `6000` |
| `reasoning_effort` | Reasoning effort for supported models: `low`, `medium`, or `high` | No | `medium` |
| `fail_on_severity` | Severities that fail the check | No | `["high","critical","security"]` |
| `review_instructions` | Inline repository-specific review instructions | No | - |
| `max_review_instructions_chars` | Max characters of review instructions to send | No | `12000` |

## Repository Instructions

For repo-specific context, pass `review_instructions` in the workflow. This keeps the review background explicit in CI configuration and avoids relying on repository checkout.

Use this for architectural facts and project-specific false-positive guidance:

```yaml
with:
  review_instructions: |
    Controllers receive already validated input from route middleware; do not request duplicate validation in controllers unless a route lacks validation middleware.
    Missing imports in changed Vue files are valid review findings when the diff clearly introduces a new unimported symbol.
```

## Setup

1. **Add an API Key**: Add `OPENAI_API_KEY` (or `ANTHROPIC_API_KEY` for Claude models) to your repository secrets
2. **GitHub Token**: The action uses `${{ secrets.GITHUB_TOKEN }}` which is automatically available in all GitHub workflows
3. **Create Workflow**: Create the workflow file as shown above
4. The action will automatically run on pull requests

**Note:** Make sure to include `github_token` and the API key for your provider (`openai_api_key` or `anthropic_api_key`) in your workflow's `with:` section.

## Security

- Sensitive files (`.env*`, key material, `secrets/`, lockfiles, build output) are excluded from AI analysis
- The action redacts recognized credentials in the diff, PR title and description, and repository review instructions before sending them to the model. The rules cover common provider keys, JWTs, URL passwords, literal credential assignments, PEM blocks, and long high-entropy string literals.
- A credential **added** by the pull request is reported as a `security` finding with its file and line, even though the model never sees the value. Treat it as compromised and rotate it.
- Only recognised code and config file types are reviewed
- OpenAI responses are requested with `store: false`; the action refuses to continue if the model rejects that setting. Anthropic's Messages API has no per-request retention setting, so this protection is OpenAI-only: for Claude models, data retention is governed by your Anthropic account's policy

### Behaviour on errors

The action fails (non-zero exit) rather than reporting a clean review when it cannot complete:

- the model's output was cut off by `max_output_tokens` even after one automatic retry with double the budget (raise `max_output_tokens`, lower `reasoning_effort`, or reduce `max_diff_chars`)
- the model's output could not be parsed
- the model refused to review the change
- the selected model's provider key is missing (a `claude-*` model needs `anthropic_api_key`, anything else `openai_api_key`)
- the workflow was not triggered by a pull request and no `PR_NUMBER` environment variable is set (the PR number is never guessed from a branch name)

## Development & Testing

The test suite runs the real action (both `src/review.js` and the bundled `dist/index.js`) against mocked GitHub, OpenAI and Anthropic APIs. No credentials are needed.

```bash
npm ci
npm test                  # behaviour tests against src/
npm run test:dist         # the same tests against the committed dist/index.js
npm run verify            # build + both test runs (do this before committing)
npm run test:known-issues # acceptance tests for planned enhancements (see docs/ENHANCEMENTS.md)
OPENAI_API_KEY=sk-... npm run eval -- --runs 3   # review-quality evaluation against a real model
ANTHROPIC_API_KEY=sk-ant-... npm run eval -- --model claude-sonnet-5-5 --runs 3
```

Model access lives in `src/model.js` (provider selection, the shared retry on truncated output) and `src/providers/` (one file per provider: request shape, error handling, response normalisation). `src/review.js` itself is provider-neutral.

See [test/README.md](test/README.md) for how the harness works and how to add tests or evaluation cases, [docs/ENHANCEMENTS.md](docs/ENHANCEMENTS.md) for the detailed findings behind each planned change, and [docs/ROADMAP.md](docs/ROADMAP.md) for the sequencing of the outstanding work and the decisions still open.

## Changelog

### v1.4.0

**Anthropic Claude support:**
- 🤖 **Model support** — Set `ai_model` to a supported `claude-*` model and provide `anthropic_api_key` for Claude reviews. The default OpenAI model is `gpt-6-luna`.
- 🧭 **Provider selection**: `claude-*` routes to Anthropic, everything else to OpenAI; the optional `ai_provider` input overrides this
- 🧠 **Capability-aware requests**: the model's capabilities are read from Anthropic's Models API, so `reasoning_effort` maps to the effort level or an extended-thinking budget and structured output is used only where supported, with no model list to maintain; if the capabilities cannot be read, rejected options are dropped one at a time and the call retried
- 🛑 **Same guarantees**: truncated output is retried with a doubled budget, refusals and incomplete responses fail the run, and secrets are redacted before the diff leaves the action, whichever provider is used
- 🧱 **Provider modules**: model access moved out of `src/review.js` into `src/model.js` and `src/providers/{openai,anthropic}.js` (the first step of ENH-21)
- 🧪 **Golden request tests**: the exact request sent to each provider is pinned, so prompt or parameter drift is caught by `npm test`
- 📋 The report now records `provider`, token `usage`, and options skipped because the model does not support them
- 🔐 Note: the `store: false` retention guard is OpenAI-only; Anthropic's API has no per-request equivalent (see Security)

### v1.3.0

**Reliability fixes (see `docs/ENHANCEMENTS.md`, ENH-01 to ENH-05):**
- 🛑 **Truncated model output no longer passes the check**: responses cut off by `max_output_tokens` are retried with a larger budget, then fail loudly instead of being reported as "No issues found"
- 🔁 **Safer model compatibility retry**: only the option the API rejects is removed; `store: false` is never dropped silently; the options used are recorded in the report
- 🔐 **Rewritten secret redaction**: explicit rules for AWS, GitHub, OpenAI/Anthropic, Stripe, Slack, Google, JWTs, URL passwords and credential assignments; file paths, identifiers and hashes are no longer destroyed; credentials added in the diff are reported as `security` findings
- 🎯 **PR number is never guessed from a branch name**: a branch such as `2024-hotfix` no longer causes PR #2024 to be reviewed
- 💬 **Only the bot's own comment is updated**: a human comment quoting the marker is left alone
- 🙅 **Model refusals are reported as refusals**
- 🧪 **Test suite and CI**: behaviour tests against `src/` and `dist/`, a review-quality evaluation harness, and a CI check that `dist/` is up to date
- 🧹 `.gitignore`: `dist/index.js` is now correctly un-ignored (`dist/*` instead of `dist`)

### v1.2.4

**Model & Parsing Improvements:**
- 🤖 **Updated default model**: Default reviewer model is now `gpt-5.5`
- 🧱 **Structured review output**: Uses strict JSON schema output through the Responses API instead of relying on plain-text formatting
- 🧼 **Reduced CI log exposure**: Stops logging the full model response body to GitHub Actions output
- 🟢 **Aligned build target**: Bundles for Node 20 to match the declared GitHub Action runtime
- 📚 **Added repo-specific instructions**: Supports a `review_instructions` workflow input and injects it into the prompt
- ⚡ **Improved review efficiency**: Caps fetched files, uses bounded output, keeps medium reasoning by default, disables response storage, and reports PR coverage truncation in the review comment

### v1.2.3

**Local Review & Stability Improvements:**
- 🖥️ **Added local review mode**: Run the same reviewer locally with `npm run review:local`
- 📄 **Added stdout JSON output**: Local runs now print the full report between `AI_REVIEW_JSON_START` and `AI_REVIEW_JSON_END`
- 🔑 **Improved local env support**: Local review accepts standard `OPENAI_API_KEY`, not just GitHub Action inputs
- 🎯 **Reduced rerun churn**: Added prompt instructions to return a comprehensive, stable set of findings in one pass
- 🧊 **Made reviews more deterministic**: Sets `temperature: 0` to reduce issue drift between reruns

### v1.2.1

**Bug Fix:**
- 🔧 **Fixed release workflow permissions**: Added `contents: write` permission to release workflow to fix GitHub Actions release creation errors

### v1.2.0

**Prompt Refinement:**
- 🎯 **Reduced false positives**: AI now understands it only sees diffs, not full files - won't flag missing imports or undefined types
- 🔧 **Tooling awareness**: Explicitly recognizes that type checkers and linters are already running
- 📊 **Improved severity classification**: Added detailed severity guidelines with examples to prevent over-escalation
- ✅ **Higher confidence threshold**: Requires 95%+ confidence before flagging issues
- 🚫 **Expanded exclusion list**: Explicitly excludes code style, theoretical concerns, and micro-optimizations
- 💡 **Focused review**: Concentrates on runtime bugs and security vulnerabilities that slip through other tools

**Improvements:**
- Reduced noise from false positives (missing imports, undefined types, etc.)
- More accurate severity levels (no longer over-characterizes issues)
- Better understanding of diff-only context
- Clearer guidelines on what to flag vs. ignore

### v1.1.4 (2025-10-16)

**Critical Fix:**
- 🔧 **Fixed content extraction**: Corrected path to use `ai.output_text` instead of `ai.response?.content`
- ✅ **Resolves empty response error**: AI responses now properly extracted and parsed
- 🎯 **Verified working**: Successfully tested with real workflow execution

### v1.1.3 (2025-10-16)

**File Support & Debugging:**
- 🌐 **Added HTML/CSS support**: Now includes .html, .htm, .css, .scss, .sass, .less files
- 🔍 **Enhanced debugging**: Added detailed logging for empty AI responses
- 🐛 **Improved troubleshooting**: Better error messages with full response structure

### v1.1.2 (2025-10-16)

**API Fix:**
- 🔧 **Fixed OpenAI Responses API parameter**: Changed from 'instructions' to 'input'
- Resolves "Missing required parameter: input" runtime error
- Ensures compatibility with OpenAI Responses API specification

### v1.1.1 (2025-10-16)

**Security Fix:**
- 🔒 **Fixed ReDoS vulnerability**: Applied CodeQL-recommended fix to regex pattern
- Prevents potential catastrophic backtracking in file path parsing
- No functional changes - all existing behavior preserved

### v1.1.0 (2025-10-16)

**Major Improvements:**
- 🎯 **Eliminated JSON parsing errors**: Switched from JSON structured output to plain-text parsing with severity markers
- 🚀 **More reliable**: Parser now handles code with quotes, braces, and special characters without breaking
- 🔧 **Robust parsing**: Tolerates AI formatting variations (spacing, markdown, case sensitivity)
- 📝 **Better debugging**: Plain text output is human-readable and easier to troubleshoot
- 🔄 **Using Responses API**: Continues to use OpenAI's modern Responses API for future compatibility

**What Changed:**
- Removed Zod schema validation and JSON structured output requirements
- AI now outputs plain text with `[SEVERITY]` markers (e.g., `[HIGH]`, `[CRITICAL]`, `[SECURITY]`)
- Enhanced text parser extracts structured data from plain text responses
- Improved artifact reporting includes both raw response and parsed structure

**Migration Notes:**
- No action required - the action works identically from a user's perspective
- All existing configurations and inputs remain unchanged
- Output format in PR comments stays the same

### v1.0.14 and earlier

Previous versions used JSON structured output which occasionally failed when reviewing code containing special characters.

## License

MIT
