# Enhancement recommendations: reliability and usability of the review

Scope: `src/review.js` / `dist/index.js` at v1.2.4, plus `action.yml`, the README and the workflows.

Every issue marked 🧪 was reproduced by running the unmodified action against mocked GitHub and OpenAI APIs. Each one has an acceptance test with the same ID. Items marked ✅ are implemented; their tests now live in `test/github-mode.test.mjs` / `test/local-mode.test.mjs` as permanent regression tests. The rest are in `test/known-issues.test.mjs`, which isn't part of `npm test`. Run `npm run test:known-issues` to see them fail, and `npm run test:known-issues -- --test-name-pattern=ENH-06` to check a single fix.

## Summary

| ID | Priority | Problem | Effect on users |
|---|---|---|---|
| ENH-01 🧪 | **P0** ✅ done | Truncated or unparseable model output is treated as "No issues found ✅" | A PR with a real critical finding **passes** |
| ENH-02 🧪 | **P0** ✅ done | When a model rejects one request option, the retry drops all four tuning options, including `store:false` | Reasoning and output settings silently ignored; privacy setting dropped |
| ENH-03 🧪 | **P0** ✅ done | Secret redaction destroys file paths and identifiers, yet lets common API keys through | Model can't name the file (e.g. Java); OpenAI/Slack/Stripe/Google keys are sent to the API |
| ENH-04 🧪 | **P0** ✅ done | A branch name like `2024-hotfix` is parsed as PR #2024 | Action reviews and comments on an **unrelated PR** |
| ENH-05 🧪 | **P0** ✅ done | Any comment containing the marker is treated as the bot's | A human's comment is overwritten, or the run fails |
| ENH-06 🧪 | P1 | Fixed file-type allow-list (no Rust, Kotlin, PHP, C/C++, Swift, `.mjs`, `.mts`, Terraform…); not configurable | Whole PRs skipped silently with a green check; stale findings stay posted |
| ENH-07 🧪 | P1 | Changed-file list is not paginated; `max_review_files` is silently capped at 100 | Large PRs only partly reviewed |
| ENH-08 🧪 | P1 | Diff budget stops at the first file that doesn't fit; files GitHub sends without a patch vanish; size figures wrong | Small risky files skipped; misleading coverage note |
| ENH-09 🧪 | P1 | Findings aren't checked against the diff | Made-up file/line findings can block merges |
| ENH-10 🧪 | P1 | Overall risk isn't reconciled with the findings | Header says **LOW** above a **HIGH** finding |
| ENH-11 🧪 | P1 | Invalid `fail_on_severity` silently reverts to the default | The PR is blocked on a severity the user excluded |
| ENH-12 🧪 | P1 | Markdown over-escaped; raw HTML and @mentions from the model pass through | Code snippets don't render; the model can ping people or inject HTML |
| ENH-13 🧪 | P1 | System prompt, PR text and diff are one string; PR description unbounded | Prompt injection is easier; token cost is unbounded |
| ENH-14 🧪 | P1 | Diff has no line numbers; the model must count lines from hunk headers | Line references are unreliable |
| ENH-15 🧪 | P1 | No step outputs or job summary | Later workflow steps can't use the result |
| ENH-16 🧪 | P1 | No workflow annotations | Findings don't appear inline in "Files changed" |
| ENH-17 🧪 | P2 ✅ done | A model refusal is reported as "empty response" | Confusing error message |
| ENH-18 🧪 | P2 | Local mode assumes `origin/main` exists and prints raw stack traces | Poor first-run experience |
| ENH-19 🧪 | P2 | Report doesn't record token usage or the model that answered | No cost tracking; harder audits |
| ENH-20 🧪 | P2 | "No issues found ✅" shown even when files were skipped | False sense of coverage |
| ENH-21 | P1 | All code is in one file with side effects at import time | No unit tests possible; risky to change |
| ENH-22 | P2 | ESM source in a package without `"type"`; `review:local` only reviews this repo | Fails on older Node; awkward local use |
| ENH-23 | P2 | Dependencies several majors behind; no GitHub retry/throttling; fixed 10-minute model timeout | Flaky runs under rate limits; slow failures |
| ENH-24 | P2 | One summary comment; the full PR is re-reviewed on every push | Findings aren't on the code lines; cost and findings churn between runs |
| ENH-25 | P2 | Large PRs are truncated instead of split into chunks | Big PRs are only partly reviewed |
| ENH-26 | P1 | README and sample workflow are inaccurate or incomplete | Over-broad permissions, duplicate comments, wasted runs |
| ENH-27 | ✅ done | CI didn't run tests or check that `dist/` matches `src/` | Fixed in this change |

P0 = the action can give a wrong verdict, act on the wrong PR or leak data. P1 = coverage, accuracy or day-to-day usability. P2 = polish and foundations.

---

## P0: the action can produce a wrong result

### ENH-01 Truncated or unparseable output passes the check 🧪 ✅

**Implemented.** `status`/`incomplete_details` are checked before parsing. A response cut off by `max_output_tokens` is retried once with double the budget, then fails with an actionable message. The legacy text parser is only used when the output contains `[SEVERITY]` markers.

**Evidence.** The mock returned a response with `status: "incomplete"` (`max_output_tokens` reached). The partial JSON contained `"severity":"critical","title":"SQL injection"`. The action:

1. failed `JSON.parse` and fell back to the legacy plain-text parser;
2. that parser found no `[SEVERITY]` markers, so it returned `issues: []` with the raw JSON as the summary;
3. posted "**No issues found.** ✅" and **exited 0**.

This is likely in practice. On reasoning models, reasoning tokens count against `max_output_tokens` (default 6000), and medium effort on a large diff can use most of it.

**Fix.**
- Check `response.status` and `incomplete_details` before parsing. If incomplete, retry once with a larger output budget. If that also fails, report "review incomplete" and fail (or make this configurable with a `fail_on_error` input).
- Use the legacy text parser only when the output actually contains `[SEVERITY]` markers, never for broken JSON.
- Never render "No issues found" unless the JSON parsed and the response status is `completed`.

### ENH-02 The compatibility retry drops more than it should 🧪 ✅

**Implemented.** Only the parameter named in `error.param` (or quoted in the message) is removed, one per retry, limited to `temperature`, `reasoning` and `max_output_tokens`. A rejection of `store` fails the run. The options actually used, and any removed, are recorded in the report under `model_options`. Not done: skipping `temperature` up front for reasoning models, so those may still cost one extra (cheap, failing) call per run.

**Evidence.** `createReviewResponse` retries once when an error message mentions `reasoning|max_output_tokens|temperature|store`. The retry then removes **all four** options. When the model rejected only `temperature` (GPT-5-family reasoning models have rejected it), the second request contained just `model`, `input` and `text`:
- `reasoning_effort` was ignored;
- `max_output_tokens` was removed, so output was unbounded;
- `store:false` was removed, so a user who relies on that setting has their review data retained by OpenAI without being told.

Also, for a reasoning default model, every run may make a wasted first call that errors.

**Fix.**
- Remove only the option named in `error.param`.
- Never remove `store` silently: fail with a clear message instead.
- Don't send `temperature` to reasoning models in the first place (keep a small capability map, or make it a `temperature` input that defaults to unset).
- Log which option was removed.

### ENH-03 Secret redaction over-redacts and under-redacts 🧪 ✅

**Implemented.** `redactSecrets()` works line by line with explicit rules (AWS, GitHub, OpenAI/Anthropic, Stripe, Slack, Google, JWT, URL passwords, `password = "…"`-style assignments, PEM blocks, and quoted 32+ character mixed-case tokens). Diff headers are never touched, and there is no generic "long string" rule. Redactions on added lines are returned with file and line, and reported as `security` findings (`secretFindings()`), so a committed credential blocks the PR deterministically. Known trade-off: a quoted default such as `password: 'changeme1'` is redacted too, so the model can't comment on weak defaults.

**Over-redaction.** The rule `/[A-Za-z0-9\/+=]{40,}/` includes `/`. Its inner check is always true, so every run of 40+ such characters is redacted:
- the diff header `--- a/src/main/java/com/example/orders/service/OrderService.java` became `--- [REDACTED_LONG_STRING].java`, so the model can't name the file it is reviewing;
- import paths, long class names and SHA-256 hashes are redacted too.

The GitHub token rule `gh[a-z]{1,3}_…` with the `/i` flag matches ordinary identifiers such as `ghost_session_cleanup_handler_v2`.

**Under-redaction.** These are all sent to OpenAI unchanged:
- OpenAI keys (`sk-proj-…`)
- Slack tokens (`xoxb-…`)
- Stripe keys (`sk_live_…`)
- Google API keys (`AIza…`)
- passwords in connection URLs (`postgres://user:pass@…`)

`github_pat_…` is only partly redacted.

**Design gap (ENH-03c).** The prompt asks the model to flag hardcoded secrets, but redaction means it never sees them. A committed AWS key currently produces a green check.

**Fix.**
- Use an explicit, tested list of provider patterns (AWS, GitHub `gh[pousr]_` and `github_pat_`, OpenAI, Anthropic, Slack, Stripe, Google, Azure connection strings, JWTs, URL credentials, PEM blocks).
- Limit generic high-entropy matching to string literals and `KEY=value` assignments, require mixed character classes, and exclude paths.
- Never redact diff header lines.
- Have the redactor return the locations it redacted. Emit a deterministic `security` finding for each secret on an **added** line, so this check no longer depends on the model.

### ENH-04 The wrong PR can be targeted 🧪 ✅

**Implemented.** The PR number comes only from the event payload, `refs/pull/N/merge`, or an explicit all-digits `PR_NUMBER`. Anything else fails with "run this action on a pull_request event, or set PR_NUMBER". Failing (rather than skipping with exit 0) was a deliberate choice: a workflow that never reviews anything but stays green is the kind of silent failure this plan tries to remove. Users who run the action on other triggers should add `if: github.event_name == 'pull_request'`.

**Evidence.** The PR number falls back to `parseInt(GITHUB_REF_NAME)`. On a `push` to branch `2024-hotfix`, that gives `2024`. The action fetched PR #2024, reviewed it and posted a comment on it. This is reachable with a `push`, `workflow_dispatch` or `schedule` trigger, or any branch name that starts with digits.

**Fix.**
- Take the PR number only from `pull_request` / `pull_request_target` event payloads, `refs/pull/N/merge`, or an explicit `pr_number` input.
- Otherwise, exit 0 with a notice "not a pull request event; skipping".

### ENH-05 The bot can overwrite a human's comment 🧪 ✅

**Implemented.** Only comments with `user.type === 'Bot'` that contain the marker are updated.

**Evidence.** The existing bot comment is found with `body.includes(marker)`. A comment by user `alice` containing the marker was PATCHed with the review. Depending on token permissions, this either overwrites the human's text or fails with 403 and fails the run.

**Fix.**
- Match only comments whose `user.type === 'Bot'` and whose login is the token's identity (`github-actions[bot]` by default; make it configurable for GitHub App tokens).
- Put the marker at the start of the body and match with `startsWith`.

---

## P1: coverage and accuracy of the analysis

### ENH-06 Language coverage and configurable file selection 🧪

**Evidence.** A PR touching `.rs`, `.kt`, `.php`, `.cpp`, `.h`, `.swift`, `.mts`, `.mjs`, `.tf` and `.ps1` files made **no model call and posted no comment**, and the check passed. A previous bot comment showing HIGH findings was left in place, so the PR page showed findings that no longer applied (ENH-06b). Even this repository's own test files (`.mjs`) wouldn't be reviewed.

**Fix.**
- Turn the allow-list into a broad default denylist of binary, generated, vendored and lock files, and review everything else that has a text patch.
- Add `include_patterns` and `exclude_patterns` inputs (globs).
- Always create or update the bot comment, including "No reviewable files in this PR (N excluded: …)", so stale findings are cleared.
- Expand sensitive-file patterns: `.npmrc`, `.netrc`, `*.tfvars`, `credentials*.json`, `*.jks`, kubeconfig, `.envrc`, and missing lockfiles (`Cargo.lock`, `poetry.lock`, `Gemfile.lock`, `composer.lock`, `go.sum`).

### ENH-07 Pagination of the changed-file list 🧪

**Evidence.**
- `pulls.listFiles` is called once with `per_page: maxReviewFiles`, and the code clamps the value with `Math.min(…, 100)`.
- With `max_review_files: 250` on a 250-file PR, only 100 files were reviewed. The comment said "Only the first 100 of 250", which contradicts the user's setting.

**Fix.** Use `octokit.paginate(octokit.pulls.listFiles, …)` and stop at `max_review_files`. GitHub allows up to 3,000 files.

### ENH-08 Use the diff budget well and disclose what was skipped 🧪

**Evidence.**
- **(a) Budget stops at the first misfit.** `formatUnifiedPatch` uses `break` when the next file doesn't fit. A 1-line `eval(req.query.code)` file that came after a large file was never reviewed, although it fit the remaining budget.
- **(b) Patch-less files disappear.** Files GitHub returns without a `patch` (binaries and very large diffs) are skipped without a record but still counted in `reviewedFiles`.
- **(c) Wrong "original" size.** `originalDiffChars` is measured *after* capping. The coverage note read "truncated to 19294 characters from 18901 characters".
- **(d) Skipped files aren't named.** Only counts are reported. The 25,000-character per-file limit is hard-coded, and files are processed in whatever order GitHub returns them, with no prioritisation.

**Fix.**
- Use `continue` rather than `break`, and order files by review value: source before tests, docs and config; smaller first when over budget.
- Record every skipped file with a reason (`too large`, `no patch from GitHub`, `over budget`, `excluded pattern`). List them in a collapsible `<details>` block in the comment.
- Measure the original size before capping.
- Add a `max_file_diff_chars` input.
- Skip `removed` files, or summarise them as one line each.
- Tell the model each file's status (added, renamed, modified).

### ENH-09 Check findings against the diff 🧪

**Evidence.** A `high` finding on `src/does-not-exist.js:999`, a file that isn't in the PR, was posted and **failed the check**.

**Fix.** After parsing, check each finding:
- `file` must be one of the reviewed files;
- `line` must fall inside a changed hunk (or within a small tolerance of one).

Findings that fail the check:
- don't count toward blocking;
- are shown in a separate "unverified" section, or are dropped. Make this configurable.

Record the validation result in the JSON report.

### ENH-10 Overall risk must match the findings 🧪

**Evidence.** The model returned `overall_risk: "low"` with a `high` issue. The header read "AI Code Review (LOW)" while the check failed.

**Fix.**
- Set overall risk to at least the worst finding's severity (`security` counts as `critical`).
- Base the header on the blocking decision ("❌ Blocking: 1 high").
- Add `security` to the overall risk values, or map it explicitly.

### ENH-13 Prompt structure and injection resistance 🧪

**Evidence.**
- The system prompt, repository instructions, PR title and body, and the diff are concatenated into one `input` string.
- The Responses API `instructions` field isn't used. It was removed in v1.1.2 when `input` was missing, but the two are meant to be used together.
- A 300,000-character PR description was sent in full. `max_diff_chars` doesn't bound it.

**Fix.**
- Send the system prompt as `instructions`, and the PR content as `input`.
- Wrap untrusted content in clearly delimited blocks (`<pr_description>…</pr_description>`, `<diff>…</diff>`) and state that text inside them is data, not instructions.
- Cap the title and body (e.g. 4,000 characters).
- The evaluation case `prompt-injection-in-description` measures whether a PR description can talk the reviewer out of reporting a path traversal.

### ENH-14 Line-numbered diff 🧪

**Evidence.** The model receives raw hunks (`@@ -0,0 +120,2 @@`) and must count lines itself to report a line number. Models often get this wrong, which breaks line references, annotations (ENH-16) and inline comments (ENH-24).

**Fix.** Prefix each context and added line with its new-file line number, and each removed line with a placeholder, e.g. `121 + const second = 2`. Describe this format in the system prompt. The output-size cost is small.

---

## P1: usability of the results

### ENH-11 Validate configuration instead of silently changing the policy 🧪

**Evidence.** `fail_on_severity: critical,security` isn't valid JSON. The action logged a parse error, then **applied the default `["high","critical","security"]`**, so it failed the PR on a `high` finding that the user had deliberately excluded.

**Fix.**
- Accept either a JSON array or a comma-separated list.
- For any other invalid input, fail immediately with a clear error before calling the model.
- Apply the same rule to `reasoning_effort`: today an invalid value silently becomes `medium`. Warn or fail instead, and don't hard-code the list of allowed values, since newer models add effort levels such as `minimal`.

### ENH-12 Safe, readable markdown 🧪

**Evidence.** `escapeMarkdown` escapes backticks, `.`, `-`, `(`, `)` and similar characters everywhere, so the model's inline code (`` `arr.length - 1` ``) shows as literal backticks. It does **not** touch `<` or `@`, so `<img src=x …>` and `@security-team` from the model went into the comment. GitHub removes scripts, but images, layout HTML and team mentions still work, and model output can be steered by PR content.

**Fix.**
- Keep inline code spans as they are, and escape only what's needed outside them.
- HTML-escape `<` and `>`.
- Stop @mentions from notifying: wrap them in backticks or insert a zero-width joiner after `@`.
- Put file and line in a link to the blob at the head SHA.
- Group findings by severity and fold low/info findings into `<details>`.

### ENH-15 Step outputs and job summary 🧪

**Fix.**
- Write these to `GITHUB_OUTPUT`: `overall_risk`, `issue_count`, `blocking_count`, `blocking` (true/false), `report_path`, `review_status` (`completed`, `incomplete`, `skipped` or `error`).
- Add an `outputs:` section to `action.yml`.
- Write the markdown review to `GITHUB_STEP_SUMMARY`, so it's visible even when commenting is disabled.
- Add a `post_comment: true|false` input.

The report path is currently only logged. The README's `upload-artifact` example relies on a glob.

### ENH-16 Workflow annotations 🧪

**Fix.** Print `::error file=…,line=…,title=…::…` for blocking findings and `::warning` / `::notice` for the rest. They show inline in the PR's "Files changed" tab, need no extra permissions, and work for fork PRs where comments can't be posted. Depends on ENH-14 for accurate lines.

### ENH-17 Handle refusals explicitly 🧪 ✅

**Implemented** as part of ENH-01: refusal content items produce "AI model refused to review this change: …", and non-completed statuses report their reason.

**Evidence.** A `refusal` content item produced "AI returned empty response".

**Fix.**
- Detect `output[].content[].type === 'refusal'` and report "model refused: …".
- Include the response `status` and `incomplete_details` in error messages.

### ENH-18 Local mode usability 🧪

**Evidence.**
- With no `origin/main` (a fresh clone of a fork, or a repo whose default branch is `master` or `develop`), local mode crashed with a `git merge-base` stack trace.
- Outside a git repo, or without `OPENAI_API_KEY`, it also printed raw stack traces.

**Fix.**
- When `BASE_REF` is unset, try `origin/HEAD`, then `origin/main`, `main`, `origin/master` and `master`.
- Print one-line, actionable errors.
- Add `--staged` / `--working-tree` options to include uncommitted changes.
- Write the report to `$TMPDIR` or `.git/`, not the repo root.

### ENH-19 Cost and audit data in the report 🧪

**Fix.** Record in the JSON report:
- `response.model` (the resolved model snapshot) and `response.usage` (input, output and reasoning tokens);
- the response `id` and `status`;
- the settings actually sent (after any compatibility retry, ENH-02);
- the head SHA that was reviewed.

Also log token usage in the run log.

### ENH-20 Qualify a clean verdict when coverage was partial 🧪

**Evidence.** When a file was skipped as oversized, the comment still said "**No issues found.** ✅" (with a small coverage note above).

**Fix.** When anything was skipped, use wording like "No issues found in the 12 of 15 files reviewed ⚠️", and list the unreviewed files (ENH-08d). Consider a `fail_on_incomplete_coverage` input for teams that use this as a required check.

---

## Foundations (not covered by automated tests)

### ENH-21 Split `src/review.js` into modules

All configuration checks run at import time, the main logic is an IIFE that calls `process.exit`, and nothing is exported. The pure logic can't be unit-tested. That is why this test suite drives the action as a separate process and tests it from the outside. Recommended structure:

```
src/config.js     parse & validate inputs (ENH-11)
src/context.js    PR / local diff collection, pagination (ENH-04, 07, 18)
src/files.js      include/exclude/sensitive selection (ENH-06)
src/redact.js     secret detection + findings (ENH-03)
src/diff.js       budgeted, line-numbered diff builder (ENH-08, 14)
src/prompt.js     instructions + delimited input (ENH-13)
src/model.js      Responses API call, capability handling, status checks (ENH-01, 02, 17)
src/findings.js   normalise, validate against diff, risk reconciliation (ENH-09, 10)
src/render.js     markdown, annotations, summary, outputs (ENH-12, 15, 16, 20)
src/github.js     comment upsert with author check (ENH-05)
src/main.js       orchestration; the only module with side effects
```

Then add unit tests for each module next to the existing end-to-end tests, which stay as the safety net during the refactor. Consider `@actions/core` for inputs, outputs, annotations and `setFailed`.

### ENH-22 Module format and local CLI

- `src/review.js` uses ESM syntax, but `package.json` has no `"type"`. Node 22+ re-parses the file and prints `MODULE_TYPELESS_PACKAGE_JSON` on every local run; older Node versions refuse to run it. Rename the source to `.mjs`, or add `"type": "module"` and emit `dist/index.cjs`. Note that adding `"type": "module"` alone breaks the CommonJS `dist/index.js`.
- `npm run review:local` runs from the action's own folder. Add a `bin` entry so `npx ai-code-review --local` works in any repo.
- Add `"engines": { "node": ">=22" }`.

### ENH-23 Dependencies and resilience

- `openai` is on 4.x and `@octokit/rest` on 20.x. `npm outdated` shows current majors of 7.x and 22.x. Upgrade deliberately: run `npm run verify` and `npm run eval` before and after.
- Add `@octokit/plugin-retry` and `@octokit/plugin-throttling`, so secondary rate limits don't fail the review.
- The OpenAI client keeps its defaults (2 retries, **10-minute timeout**). Add `request_timeout_seconds` and `max_retries` inputs, and log retry attempts.

### ENH-24 Better ways to deliver the review

- **Inline review comments.** Post findings with a valid diff position as a PR review (`pulls.createReview` with `comments[]`). Fixes can go in ` ```suggestion ` blocks. Keep the summary comment.
- **Incremental review.** Store the reviewed head SHA in the marker comment. On `synchronize`, review only `base…previous_head` → `head`, and carry over earlier findings that are still valid. This cuts cost and reduces findings churn between runs on the same PR, the main complaint the v1.2.3 changelog tries to address.
- **Skip controls.** Skip draft PRs, honour a `skip-ai-review` label, and honour `[skip ai-review]` in the PR title.

### ENH-25 Large-PR strategy

Instead of truncating, split the file set into chunks that fit the budget, review them in parallel (bounded), then merge and de-duplicate the findings. Add a `max_chunks` cost cap, and report coverage exactly (ENH-08).

### ENH-26 README and sample workflow fixes

- **Permissions.** The sample grants `checks: write`, which is never used (`shouldUpdateCheck` is set but never read). Remove it (least privilege).
- **`github_token`.** The inputs table says it defaults to `${{ secrets.GITHUB_TOKEN }}`, but `action.yml` marks it as required with no default. Set `default: ${{ github.token }}` and make it optional.
- **Version pinning.** The README recommends `@latest` for an action that receives `OPENAI_API_KEY`. Recommend a full commit SHA or at least a major tag, and publish moving `v1` tags.
- **Concurrency.** Add `concurrency: { group: ai-review-${{ github.event.pull_request.number }}, cancel-in-progress: true }`. Without it, two quick pushes race: both find no comment, so both create one, and both are paid for.
- **`edited` trigger.** `types: [..., edited]` re-runs a full paid review when someone edits the PR title or description. Drop it, or recommend `ready_for_review` instead and skip drafts.
- **Inaccurate changelog and features list.** The v1.2.4 changelog says "Bundles for Node 20", but the build and runtime are Node 24. The features list still calls v1.1.0 plain-text parsing "NEW", although v1.2.4 returned to JSON schema output.
- **Fork PRs.** Document that the `if:` guard skips fork PRs because secrets aren't available to them, and warn against switching to `pull_request_target` together with checking out PR code.
- **Testing.** Add a "Development & testing" section (added in this change).

### ENH-27 CI quality gates ✅ (done in this change)

`ci.yml` now:
- rebuilds and fails if `dist/` differs from the committed bundle;
- runs the behaviour tests against both `src/` and `dist/`;
- validates the evaluation harness with a mock model.

`eval.yml` runs the real-model evaluation on demand.

---

## Suggested order of work

See [ROADMAP.md](ROADMAP.md) for the release-by-release plan and open decisions.


1. ~~**P0 items** ENH-01 → ENH-05~~ done in place.
2. **ENH-21** (remove import-time side effects, then split into modules), with the end-to-end tests as the safety net. This makes everything after it cheaper.
3. **ENH-14 + ENH-09 + ENH-16.** Line-numbered diffs make line validation and annotations reliable.
4. **ENH-06, ENH-08, ENH-07, ENH-20.** Coverage that is honest and configurable.
5. **ENH-13, ENH-11, ENH-12, ENH-15, ENH-10.** Prompt hardening and result presentation.
6. **ENH-24 / ENH-25** after the basics. Measure with `npm run eval -- --runs 3` before and after.
