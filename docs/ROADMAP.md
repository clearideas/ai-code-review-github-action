# Roadmap: outstanding work after v1.3.0

v1.3.0 ships the P0 fixes from [ENHANCEMENTS.md](ENHANCEMENTS.md) (ENH-01 to ENH-05, plus ENH-17) and the test harness. Everything below is still open. This document is the discussion of what to do next, in what order, and the decisions that need an owner. The detailed evidence for each item is in ENHANCEMENTS.md; each 🧪 item has a failing acceptance test in `test/known-issues.test.mjs`.

## Where things stand

| Area | State |
|---|---|
| Wrong verdicts (fail-open, wrong PR, overwritten comments, leaked/destroyed content) | Fixed in v1.3.0 |
| Coverage (which files and how much of the diff get reviewed) | Open: ENH-06, 07, 08, 20, 25 |
| Accuracy of findings (locations, validation, risk level) | Open: ENH-09, 10, 14 |
| Prompt quality and injection resistance | Open: ENH-13 (needs an eval baseline first) |
| Delivery of results (outputs, annotations, markdown, inline comments) | Open: ENH-12, 15, 16, 24 |
| Configuration ergonomics | Open: ENH-11, 18, 22 |
| Engineering foundations | Open: ENH-19, 21, 23, 26. v1.4.0 took the first step of ENH-21: model access now lives in `src/model.js` and `src/providers/` |

## The structural question

The P0 fixes went into the monolith deliberately: small, reviewable diffs, shipped fast. That approach stops paying off at the next tier. Three of the most valuable remaining items (the diff builder ENH-08/14, finding validation ENH-09, and the renderer ENH-12/15/16) are logic-dense, share data structures, and need unit tests that can't be written while `src/review.js` validates env vars and constructs API clients at import time.

Recommendation: make **ENH-21** the first item of the next release, in two steps that are each behaviour-preserving and verified by `npm run verify`:

1. Remove import-time side effects: wrap config in `loadConfig(env)`, the IIFE in `main()` that returns a result, and call `process.exit` once at the bottom of the entry file.
2. Move pure functions into five modules (`config`, `diff`, `model`, `findings`, `render`) and export them. Same esbuild command, same `dist/index.js` shape.

Everything after that gets a unit test next to it. The end-to-end tests stay as the safety net.

If there's pressure to ship specific P1 items before the split, the ones that are safe to do in place are marked "in place OK" below.

## Proposed sequencing

### v1.3.x: small, low-risk, in place OK

| Item | What | Effort | Notes |
|---|---|---|---|
| ENH-07 🧪 | Paginate `pulls.listFiles`; remove the hard 100 cap | S | One `octokit.paginate` call |
| ENH-10 🧪 | Overall risk ≥ worst finding | S | Map `security` → `critical` for the header |
| ENH-11 🧪 | Validate `fail_on_severity` / `reasoning_effort`; accept comma lists; fail on junk | S | Behaviour change: invalid config fails instead of silently using defaults. Call it out in the changelog |
| ENH-19 🧪 | Record `usage`, `response.model`, response id and head SHA in the report | S | `model_options` is already recorded |
| ENH-20 🧪 | Qualify "No issues found" when files were skipped | S | Pure wording; pairs with ENH-08d later |
| ENH-26 | README/workflow fixes: drop `checks: write`, default `github_token`, SHA pinning, `concurrency` group, drop `edited` trigger, fix Node 20 / "NEW in v1.1.0" statements | S | Docs only, but changes the guidance users copy |
| ENH-22 | Rename source to `.mjs` or set `"type": "module"` + emit `dist/index.cjs`; add `bin` so `npx` works in any repo; `engines` | S | Removes the `MODULE_TYPELESS_PACKAGE_JSON` warning on every local run |

### v1.4.0: structure, then accuracy and delivery

| Item | What | Effort | Depends on |
|---|---|---|---|
| ENH-21 | De-side-effect and split into modules | M | — |
| ENH-14 🧪 | Line-numbered diff; hunk ranges kept as data | M | ENH-21 |
| ENH-09 🧪 | Validate findings against the diff; unverified findings don't block | S | ENH-14 |
| ENH-16 🧪 | `::error`/`::warning` annotations on file/line | S | ENH-14, 09 |
| ENH-15 🧪 | `GITHUB_OUTPUT` values, `GITHUB_STEP_SUMMARY`, `outputs:` in action.yml, `post_comment` input | S | ENH-21 (single exit point) |
| ENH-12 🧪 | Markdown: keep code spans, escape HTML, neutralise @mentions, link file:line | S | — |
| ENH-13 🧪 | `instructions` + delimited `input`, capped PR body, prompt rewrite, `confidence` field | M | Eval baseline (see below) |

### v1.5.0: coverage and resilience

| Item | What | Effort | Depends on |
|---|---|---|---|
| ENH-06 🧪 | Denylist instead of allowlist; `include_patterns` / `exclude_patterns`; always upsert the comment | M | Needs a glob dependency (e.g. `picomatch`) |
| ENH-08 🧪 | Budget packing (`continue`, prioritisation), disclose skipped files with reasons, correct sizes, `max_file_diff_chars` | M | ENH-14 (shares the builder) |
| ENH-18 🧪 | Local mode: base-ref fallback chain, friendly errors, `--staged`, report location | S | — |
| ENH-23 | Upgrade `openai` and `@octokit/rest`; add retry/throttling plugins; timeout and retry inputs | M | Run `npm run verify` and `npm run eval` before and after |

### Later / 2.0 candidates

| Item | What | Why later |
|---|---|---|
| ENH-24 | Inline review comments with suggestion blocks; incremental review of new commits only; draft/label skips | Biggest UX win, but changes the comment model and needs ENH-14/09 to be reliable first |
| ENH-25 | Chunked multi-pass review for large PRs | Cost model and de-duplication need design; ENH-08 covers most cases until then |

## Decisions that need an owner

1. **Fail or skip when there's no PR?** v1.3.0 fails with a clear message. Skipping with exit 0 is friendlier for workflows with mixed triggers, but a misconfigured workflow would then stay green forever. Current position: keep failing; document `if: github.event_name == 'pull_request'`.
2. **Default file policy: allowlist or denylist?** Today's allowlist silently skips whole languages (ENH-06). A denylist reviews everything with a text patch, which is right for correctness but raises token cost on repos with large generated or data files. Proposal: denylist plus a default `exclude_patterns` covering generated, vendored and data files, and document the cost implication.
3. **`security` as a severity or a tag?** SQL injection is both "security" and "critical", so the same bug gets different labels on different runs. Changing it affects `fail_on_severity` values users already have. Proposal: keep the severity for compatibility, define precedence in the prompt ("any exploitable vulnerability is `security`"), revisit for 2.0.
4. **Invalid configuration: fail or warn?** ENH-11 proposes failing. That turns a today-silent misconfiguration into a red check after upgrade. Proposal: fail, and list it under breaking changes in the changelog.
5. **Unverified findings (ENH-09): drop, demote or show separately?** Proposal: show in a separate "could not be verified against the diff" section, non-blocking, with an input to drop them entirely.
6. **`temperature` on reasoning models.** v1.3.0 still sends it and relies on the per-parameter retry, costing one failing call per run on models that reject it. A capability map fixes that but has to be maintained as models change. Proposal: add a `temperature` input that defaults to unset, and stop sending it unless configured.
7. **Coverage as a gate.** Should a review that skipped files be allowed to pass a required check? Proposal: add `fail_on_incomplete_coverage` (default `false`) with ENH-20.

## Prompt changes need a baseline first

ENH-13 is the only item whose effect can't be judged from the behaviour tests. Before changing the prompt, schema or default model:

1. Run `OPENAI_API_KEY=… npm run eval -- --runs 3` on the current prompt and keep the results file.
2. Make the change.
3. Run it again and compare recall, false-block rate and stability.

The evaluation harness has only been validated with a mock model so far. The first real run will also show whether the planted cases are pitched right; expect to adjust one or two.

## Release checklist

```bash
npm ci
npm run verify            # build, test src, test dist; dist/ must match the committed bundle
npm run test:known-issues # backlog: everything listed here should still fail; anything passing should be promoted
npm run eval:dry          # harness sanity check
git diff --stat           # src/ and dist/ change together
```

Then tag `vX.Y.Z`; `.github/workflows/release.yml` builds and publishes the tarball. Update the pinned version in the README's "Version Options" section.
