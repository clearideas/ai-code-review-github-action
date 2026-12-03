import fs from 'node:fs'
import { execFileSync } from 'node:child_process'
import { Octokit } from '@octokit/rest'
import { resolveProvider, createProvider, generateReview } from './model.js'

const isLocalMode = process.argv.includes('--local')

// Get inputs from GitHub Action environment
const {
  INPUT_GITHUB_TOKEN: GITHUB_TOKEN,
  INPUT_OPENAI_API_KEY,
  OPENAI_API_KEY,
  INPUT_ANTHROPIC_API_KEY,
  ANTHROPIC_API_KEY,
  INPUT_AI_PROVIDER,
  INPUT_AI_MODEL: AI_MODEL = 'gpt-6-luna',
  INPUT_MAX_DIFF_CHARS: MAX_DIFF_CHARS = '180000',
  INPUT_MAX_REVIEW_FILES: MAX_REVIEW_FILES = '100',
  INPUT_MAX_OUTPUT_TOKENS: MAX_OUTPUT_TOKENS = '6000',
  INPUT_REASONING_EFFORT: REASONING_EFFORT = 'medium',
  INPUT_FAIL_ON_SEVERITY: FAIL_ON_SEVERITY = '["high","critical","security"]',
  INPUT_REVIEW_INSTRUCTIONS: REVIEW_INSTRUCTIONS = '',
  INPUT_MAX_REVIEW_INSTRUCTIONS_CHARS: MAX_REVIEW_INSTRUCTIONS_CHARS = '12000',
  GITHUB_REPOSITORY,
} = process.env

// Claude models are served by Anthropic, everything else by OpenAI, unless
// ai_provider says otherwise. Only the selected provider's key is required.
const AI_PROVIDER = resolveProvider(INPUT_AI_PROVIDER, AI_MODEL)
const PROVIDER_API_KEY =
  AI_PROVIDER === 'anthropic' ? INPUT_ANTHROPIC_API_KEY || ANTHROPIC_API_KEY : INPUT_OPENAI_API_KEY || OPENAI_API_KEY

if (!PROVIDER_API_KEY) throw new Error(`Missing ${AI_PROVIDER}_api_key input (model "${AI_MODEL}" is served by ${AI_PROVIDER})`)
if (!isLocalMode && !GITHUB_TOKEN) throw new Error('Missing github_token input')
if (!isLocalMode && (!GITHUB_REPOSITORY || !GITHUB_REPOSITORY.includes('/'))) {
  throw new Error('Missing or invalid GITHUB_REPOSITORY (expected owner/repo)')
}

const [owner, repo] = isLocalMode ? [null, null] : GITHUB_REPOSITORY.split('/')

// Get PR number from GitHub event or environment
let prNumber
if (!isLocalMode && process.env.GITHUB_EVENT_PATH) {
  try {
    const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'))
    prNumber = event.pull_request?.number
  } catch (error) {
    console.warn('Could not read GitHub event:', error.message)
  }
}

// Fallbacks: the merge ref of a pull_request run, or an explicit PR_NUMBER.
// Branch names are deliberately NOT parsed: a branch called "2024-hotfix"
// would otherwise be treated as PR #2024 and get that PR's review comment.
if (!isLocalMode && !prNumber) {
  const candidate = process.env.GITHUB_REF?.match(/^refs\/pull\/(\d+)\/merge$/)?.[1] || process.env.PR_NUMBER
  if (candidate && /^\d+$/.test(candidate.trim())) prNumber = parseInt(candidate, 10)
}

if (!isLocalMode && !Number.isInteger(prNumber)) {
  throw new Error(
    'Unable to determine pull request number: run this action on a pull_request event, or set PR_NUMBER explicitly',
  )
}

const octo = isLocalMode ? null : new Octokit({ auth: GITHUB_TOKEN })
const provider = createProvider(AI_PROVIDER, { apiKey: PROVIDER_API_KEY })
const maxDiffChars = parsePositiveInt(MAX_DIFF_CHARS, 180000)
const maxReviewFiles = Math.min(parsePositiveInt(MAX_REVIEW_FILES, 100), 100)
const maxOutputTokens = parsePositiveInt(MAX_OUTPUT_TOKENS, 6000)
const validReasoningEfforts = new Set(['low', 'medium', 'high'])
const reasoningEffort = validReasoningEfforts.has(REASONING_EFFORT) ? REASONING_EFFORT : 'medium'

let failOn
try {
  const parsed = JSON.parse(FAIL_ON_SEVERITY)
  if (!Array.isArray(parsed)) {
    throw new Error('FAIL_ON_SEVERITY must be a JSON array')
  }
  const validSeverities = ['info', 'low', 'medium', 'high', 'critical', 'security']
  const invalid = parsed.filter(s => !validSeverities.includes(s))
  if (invalid.length > 0) {
    throw new Error(`Invalid severities in FAIL_ON_SEVERITY: ${invalid.join(', ')}`)
  }
  failOn = new Set(parsed)
} catch (error) {
  console.error('Failed to parse FAIL_ON_SEVERITY:', error.message)
  console.error('Using default: ["high", "critical", "security"]')
  failOn = new Set(['high', 'critical', 'security'])
}

function truncate(str, n) {
  if (str.length <= n) return str
  return str.slice(0, n) + '\n\n[...diff truncated for token safety...]'
}

function truncateWithMetadata(str, n) {
  return {
    text: truncate(str, n),
    truncated: str.length > n,
    originalChars: str.length,
    maxChars: n,
  }
}

function parsePositiveInt(value, fallback) {
  const parsed = parseInt(value, 10)
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback
}

function runGit(args, options = {}) {
  return execFileSync('git', args, {
    encoding: 'utf8',
    cwd: options.cwd,
    maxBuffer: parsePositiveInt(process.env.GIT_MAX_BUFFER_BYTES, 64 * 1024 * 1024),
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trimEnd()
}

function cleanInstructions(text, maxChars) {
  return truncate(redactSecrets(text.trim()).text, maxChars)
}

function getReviewInstructions() {
  const maxChars = parsePositiveInt(MAX_REVIEW_INSTRUCTIONS_CHARS, 12000)
  return REVIEW_INSTRUCTIONS.trim() ? cleanInstructions(REVIEW_INSTRUCTIONS, maxChars) : ''
}

// Exclude obviously sensitive files and paths from being sent to AI
const SENSITIVE_FILE_PATTERNS = [
  /(^|\/)\.env(\..*)?$/i,
  /(^|\/)secrets?(\/|$)/i,
  /(^|\/)node_modules\//,
  /(^|\/)dist\//,
  /(^|\/)build\//,
  /(^|\/)coverage\//,
  /(^|\/)vendor\//,
  /(^|\/)\.git\//,
  /\.pem$/i,
  /\.key$/i,
  /id_rsa/i,
  /id_dsa/i,
  /\.pfx$/i,
  /\.p12$/i,
  /\.crt$/i,
  /\.cert$/i,
  /\.keystore$/i,
  /package-lock\.json$/i,
  /pnpm-lock\.yaml$/i,
  /yarn\.lock$/i,
]

function isSensitiveFile(filename) {
  return SENSITIVE_FILE_PATTERNS.some(p => p.test(filename))
}

// Focus on code files for practical review
const ALLOWED_FILE_EXTENSIONS = [
  /\.js$/i,
  /\.ts$/i,
  /\.tsx$/i,
  /\.jsx$/i,
  /\.vue$/i,
  /\.py$/i,
  /\.go$/i,
  /\.rb$/i,
  /\.java$/i,
  /\.cs$/i,
  /\.sh$/i,
  /\.sql$/i,
  /\.md$/i,
  /\.html$/i,
  /\.htm$/i,
  /\.css$/i,
  /\.scss$/i,
  /\.sass$/i,
  /\.less$/i,
  // Common config files
  /\.json$/i,
  /\.yml$/i,
  /\.yaml$/i,
]

// Allow common build/config files
const ALLOWED_FILENAMES = [/^Dockerfile$/i, /^Dockerfile\./i, /^Makefile$/i, /^package\.json$/i]

function isAllowedFile(filename) {
  const basename = filename.split('/').pop()
  return (
    ALLOWED_FILE_EXTENSIONS.some(r => r.test(filename)) ||
    ALLOWED_FILENAMES.some(r => r.test(basename))
  )
}

function filterSafeFiles(files) {
  const excluded = []
  const included = []

  for (const file of files) {
    if (isSensitiveFile(file.filename)) {
      excluded.push(`${file.filename} (sensitive pattern)`)
    } else if (!isAllowedFile(file.filename)) {
      excluded.push(`${file.filename} (not allowed extension)`)
    } else {
      included.push(file)
    }
  }

  // Log excluded files for auditability
  if (excluded.length > 0) {
    console.log(`Excluded ${excluded.length} files from AI review:`)
    excluded.slice(0, 20).forEach(reason => console.log(`  - ${reason}`))
    if (excluded.length > 20) {
      console.log(`  - ...and ${excluded.length - 20} more`)
    }
  }

  console.log(`Including ${included.length} files in AI review`)
  return included
}

function getLocalReviewContext() {
  const repoRoot = runGit(['rev-parse', '--show-toplevel'])
  const baseRef = process.env.BASE_REF || 'origin/main'
  const mergeBase = runGit(['merge-base', baseRef, 'HEAD'], { cwd: repoRoot })
  const changedFiles = runGit(['diff', '--name-only', `${mergeBase}...HEAD`], { cwd: repoRoot })
    .split('\n')
    .map(name => name.trim())
    .filter(Boolean)

  const safeFiles = filterSafeFiles(changedFiles.map(filename => ({ filename })))
  const includedFileNames = safeFiles.map(file => file.filename)
  const rawDiff =
    includedFileNames.length > 0
      ? runGit(['diff', '--no-ext-diff', '--unified=3', `${mergeBase}...HEAD`, '--', ...includedFileNames], {
          cwd: repoRoot,
        })
      : ''
  const branchName = runGit(['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: repoRoot })

  return {
    title: `Local review for ${branchName}`,
    body: `Local AI review against base ref \`${baseRef}\` from branch \`${branchName}\`.`,
    diff: rawDiff,
    diffMetadata: {
      totalChangedFiles: changedFiles.length,
      reviewedFiles: includedFileNames.length,
      excludedFiles: changedFiles.length - includedFileNames.length,
      fileListCapped: false,
      maxReviewFiles: null,
      oversizedFiles: [],
      diffCappedByBuilder: false,
      diffTruncated: false,
      originalDiffChars: rawDiff.length,
      maxDiffChars,
    },
    reviewInstructions: getReviewInstructions(),
    workspaceDir: repoRoot,
    shouldPostComment: false,
    shouldUpdateCheck: false,
    prNumber: null,
  }
}

// ---------------------------------------------------------------------------
// Secret redaction
//
// Runs over the diff before it is sent to the model. Each rule is a specific
// credential format; there is deliberately no "any long string" rule, because
// that destroyed file paths, identifiers and hashes. Diff headers are never
// touched. Redactions on added lines are returned so the action can report
// them as findings itself: the model never sees the secret, so it can't.
// ---------------------------------------------------------------------------
const SECRET_RULES = [
  { kind: 'AWS_KEY', pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { kind: 'GITHUB_TOKEN', pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g },
  { kind: 'GITHUB_TOKEN', pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/g },
  // OpenAI / Anthropic style keys (sk-..., sk-proj-..., sk-ant-...)
  { kind: 'API_KEY', pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
  // Stripe live/test secret & restricted keys
  { kind: 'STRIPE_KEY', pattern: /\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: 'SLACK_TOKEN', pattern: /\bxox[abeprs]-[A-Za-z0-9-]{10,}\b/g },
  { kind: 'GOOGLE_API_KEY', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: 'JWT', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  // Password embedded in a URL: scheme://user:password@host
  { kind: 'URL_PASSWORD', pattern: /\b([a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:)([^\s@/]+)@/gi, replace: '$1[REDACTED_URL_PASSWORD]@' },
  // AWS secret access key next to something that names it
  { kind: 'AWS_SECRET', pattern: /(aws[_-]?secret[_-]?(?:access[_-]?)?key\s*[:=]\s*["']?)([A-Za-z0-9/+=]{40})\b/gi, replace: '$1[REDACTED_AWS_SECRET]' },
  // Literal credential assignment: password = "...", api_key: '...', etc.
  {
    kind: 'CREDENTIAL',
    pattern: /((?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)["']?\s*[:=]\s*["'])([^"'\s]{8,})(["'])/gi,
    replace: (m, prefix, value, suffix) =>
      /[${}<>]|^process\.|^env\b|^\[REDACTED_[A-Z_]+\]$/i.test(value) ? m : `${prefix}[REDACTED_CREDENTIAL]${suffix}`,
  },
  // Quoted high-entropy token: 32+ chars of base64-ish text mixing upper, lower and digits.
  // Paths, hex hashes and identifiers don't match (no slashes needed, hex lacks upper-case).
  {
    kind: 'LONG_SECRET',
    pattern: /(["'])([A-Za-z0-9+/=_-]{32,})\1/g,
    replace: (m, quote, value) =>
      /[A-Z]/.test(value) && /[a-z]/.test(value) && /\d/.test(value) && !value.includes('/') ? `${quote}[REDACTED_LONG_SECRET]${quote}` : m,
  },
]
const PEM_BEGIN = /-----BEGIN ([A-Z0-9 ]+)-----/
const PEM_END = /-----END [A-Z0-9 ]+-----/
const DIFF_HEADER = /^(diff --git |index [0-9a-f]|--- (a\/|\/dev\/null)|\+\+\+ (b\/|\/dev\/null)|@@ |(old|new|deleted|similarity|rename) )/

function redactLine(line) {
  const kinds = []
  let out = line
  for (const rule of SECRET_RULES) {
    const before = out
    out = out.replace(rule.pattern, rule.replace ?? `[REDACTED_${rule.kind}]`)
    if (out !== before) kinds.push(rule.kind)
  }
  return { line: out, kinds }
}

/**
 * Redact credentials from text (a unified diff or free text).
 * Returns the redacted text plus, for diff input, the added lines where
 * something was removed: [{ file, line, kind }].
 */
function redactSecrets(text, { diff = false } = {}) {
  const redactions = []
  let file = null
  let newLine = 0
  let inHunk = false
  let oldPem = false
  let newPem = false

  const lines = text.split('\n').map(raw => {
    if (diff && DIFF_HEADER.test(raw)) {
      if (raw.startsWith('diff --git ') || raw.startsWith('--- ')) {
        file = null
        inHunk = false
        oldPem = false
        newPem = false
      }
      if (raw.startsWith('+++ ')) file = raw.match(/^\+\+\+ b\/(.+)$/)?.[1] ?? null
      const hunk = raw.match(/^(@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@)(.*)$/)
      if (hunk) {
        inHunk = true
        newLine = parseInt(hunk[2], 10)
        return hunk[1] + redactLine(hunk[3]).line
      }
      return raw
    }
    const prefix = inHunk && /^[ +-]/.test(raw) ? raw[0] : ''
    const body = prefix ? raw.slice(1) : raw
    const lineNo = prefix === '+' || prefix === ' ' ? newLine : null
    if (prefix === '+' || prefix === ' ') newLine++

    const pemLabel = body.match(PEM_BEGIN)?.[1]
    const onOldSide = prefix !== '+'
    const onNewSide = prefix !== '-'
    if (pemLabel || (onOldSide && oldPem) || (onNewSide && newPem)) {
      const endsPem = PEM_END.test(body)
      if (onOldSide) oldPem = !endsPem && Boolean(oldPem || pemLabel)
      if (onNewSide) newPem = !endsPem && Boolean(newPem || pemLabel)
      if (prefix === '+' && pemLabel?.endsWith('PRIVATE KEY')) {
        redactions.push({ file, line: lineNo, kind: 'PEM_BLOCK' })
      }
      return prefix + '[REDACTED_PEM_BLOCK]'
    }

    const redacted = redactLine(body)
    if (prefix === '+' && redacted.kinds.length) {
      for (const kind of redacted.kinds) redactions.push({ file, line: lineNo, kind })
    }
    return prefix + redacted.line
  })

  return { text: lines.join('\n'), redactions }
}

/** Deterministic findings for credentials that were redacted from added lines. */
function secretFindings(redactions) {
  const seen = new Set()
  return redactions
    .filter(r => r.file && !seen.has(`${r.file}:${r.line}:${r.kind}`) && seen.add(`${r.file}:${r.line}:${r.kind}`))
    .map(r => ({
      file: r.file,
      line: r.line,
      severity: 'security',
      title: `Hardcoded credential committed (${r.kind.toLowerCase().replace(/_/g, ' ')})`,
      detail:
        'A value matching a known credential format was added in this change. It was redacted before AI review, ' +
        'so the AI reviewer did not see it. Committed credentials must be treated as compromised.',
      suggestion: 'Remove the value from the code, load it from a secret store or environment variable, and rotate the credential.',
      tags: ['secret', 'security'],
    }))
}

function formatUnifiedPatch(files, maxChars) {
  // GitHub's listFiles returns `patch` (unified diff) per file; concatenate safely.
  let out = ''
  let totalSize = 0
  const maxFileSize = Math.min(25000, maxChars)
  const maxTotalSize = maxChars
  const oversizedFiles = []
  let diffCappedByBuilder = false

  for (const f of files) {
    if (!f.patch) continue
    if (f.patch.length > maxFileSize) {
      out += `\n--- a/${f.filename}\n+++ b/${f.filename}\n[File too large for review]\n`
      oversizedFiles.push(f.filename)
      continue
    }
    if (totalSize + f.patch.length > maxTotalSize) {
      out += `\n[Additional files truncated for size]\n`
      diffCappedByBuilder = true
      break
    }
    out += `\n--- a/${f.filename}\n+++ b/${f.filename}\n${f.patch}\n`
    totalSize += f.patch.length
  }
  return {
    diff: out,
    metadata: {
      oversizedFiles,
      diffCappedByBuilder,
      originalDiffChars: out.length,
      maxDiffChars: maxChars,
    },
  }
}

function escapeMarkdown(text) {
  // Escape markdown special characters to prevent injection
  return text.replace(/[[\\\]`*_{}()#+\-.!]/g, '\\$&')
}

function formatDiffNotice(metadata) {
  if (!metadata) return []

  const notices = []
  if (metadata.fileListCapped) {
    notices.push(
      `Only the first ${metadata.fetchedFiles || metadata.maxReviewFiles} of ${metadata.totalChangedFiles} changed files were fetched for review.`,
    )
  }
  if (metadata.diffCappedByBuilder || metadata.diffTruncated) {
    notices.push(
      `The diff was truncated to ${metadata.maxDiffChars} characters from ${metadata.originalDiffChars} characters.`,
    )
  }
  if (metadata.oversizedFiles?.length) {
    notices.push(`${metadata.oversizedFiles.length} oversized file diff(s) were skipped.`)
  }

  return notices
}

function asMarkdown(review, diffMetadata = null) {
  const lines = []
  lines.push(`### 🤖 AI Code Review (${review.overall_risk.toUpperCase()})`)
  lines.push('')
  const diffNotices = formatDiffNotice(diffMetadata)
  if (diffNotices.length) {
    lines.push('**Review coverage note:**')
    diffNotices.forEach(notice => lines.push(`- ${escapeMarkdown(notice)}`))
    lines.push('')
  }
  lines.push(escapeMarkdown(review.summary))
  lines.push('')
  if (!review.issues.length) {
    lines.push('**No issues found.** ✅')
  } else {
    lines.push(`**Findings (${review.issues.length}):**`)
    for (const [i, iss] of review.issues.entries()) {
      const escapedTitle = escapeMarkdown(iss.title)
      const escapedDetail = escapeMarkdown(iss.detail)
      const escapedSuggestion = iss.suggestion ? escapeMarkdown(iss.suggestion) : ''
      lines.push(
        `- **${i + 1}. [${iss.severity.toUpperCase()}] ${escapedTitle}** — \`${iss.file}${iss.line ? `:${iss.line}` : ''}\`\n` +
          `  ${escapedDetail}${escapedSuggestion ? `\n  **Suggestion:** ${escapedSuggestion}` : ''}`,
      )
    }
  }
  return lines.join('\n')
}

function truncateComment(text, maxLen = 60000) {
  if (text.length <= maxLen) return text
  return text.slice(0, maxLen) + '\n\n[Comment truncated for size. See artifact for full report.]'
}

// Parse plain text AI response with severity markers
function extractIssuesFromText(text) {
  const issues = []
  let overall_risk = 'low'
  let summary = ''

  // Extract overall risk from marker
  const riskMatch = text.match(/OVERALL\s+RISK:\s*(LOW|MEDIUM|HIGH|CRITICAL)/i)
  if (riskMatch) {
    overall_risk = riskMatch[1].toLowerCase()
  }

  // Extract summary (text before first severity marker or all text after OVERALL RISK)
  const firstIssueMatch = text.search(/\[(SECURITY|CRITICAL|HIGH|MEDIUM|LOW|INFO)\]/i)
  if (firstIssueMatch > 0) {
    summary = text.substring(0, firstIssueMatch).trim()
  } else {
    // No issues found, use all text
    summary = text.trim()
  }
  
  // Clean up summary - remove "OVERALL RISK:" line if present
  summary = summary.replace(/OVERALL\s+RISK:\s*(LOW|MEDIUM|HIGH|CRITICAL)\s*/gi, '').trim()
  if (!summary) {
    summary = 'AI review completed'
  }

  // Pattern to match issues: [SEVERITY] Title - file.js:line
  // More flexible pattern that handles:
  // [HIGH] Issue title - src/file.js:123
  // [SECURITY]Issue title-src/file.js (no spaces)
  // [CRITICAL] Issue title
  // **[MEDIUM]** Title (with markdown)
  // Fixed ReDoS vulnerability by excluding / from character class and matching it explicitly
  const issuePattern = /\*{0,2}\[(SECURITY|CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\*{0,2}\s*([^\n]+?)(?:\s*-\s*((?:[^\s\n:/]+(?:\/[^\s\n:/]+)*)(?:\.[a-z0-9]{1,6})?)(?::(\d+))?)?(?:\n|$)/gi
  
  let match
  while ((match = issuePattern.exec(text)) !== null) {
    const severity = match[1].toLowerCase()
    // Clean up title - remove markdown formatting
    const title = match[2].trim().replace(/\*\*/g, '').replace(/_/g, '').trim()
    const file = match[3] || 'unknown'
    const line = match[4] ? parseInt(match[4], 10) : null

    // Extract detail and suggestion from the text following this issue
    const issueStart = match.index + match[0].length
    const nextIssueMatch = text.substring(issueStart).search(/\[(SECURITY|CRITICAL|HIGH|MEDIUM|LOW|INFO)\]/i)
    const issueEnd = nextIssueMatch > 0 ? issueStart + nextIssueMatch : text.length
    const issueBody = text.substring(issueStart, issueEnd).trim()
    
    // Split issueBody into detail and suggestion
    let detail = issueBody
    let suggestion = null
    
    const suggestionMatch = issueBody.match(/Suggestion:\s*(.+?)(?=\n\n|\n\[|$)/is)
    if (suggestionMatch) {
      suggestion = suggestionMatch[1].trim()
      detail = issueBody.substring(0, suggestionMatch.index).trim()
    }
    
    if (!detail) {
      detail = 'Issue detected in code review requiring attention.'
    }

    issues.push({
      file,
      line,
      severity,
      title,
      detail,
      suggestion,
      tags: null
    })
  }

  // Fallback: determine overall risk from issue severities if not explicitly stated
  if (!riskMatch && issues.length > 0) {
    const hasCritical = issues.some(i => i.severity === 'critical' || i.severity === 'security')
    const hasHigh = issues.some(i => i.severity === 'high')
    const hasMedium = issues.some(i => i.severity === 'medium')
    
    if (hasCritical) {
      overall_risk = 'critical'
    } else if (hasHigh) {
      overall_risk = 'high'
    } else if (hasMedium) {
      overall_risk = 'medium'
    }
  }

  return {
    summary,
    overall_risk,
    issues
  }
}

const reviewResponseSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['summary', 'overall_risk', 'issues'],
  properties: {
    summary: {
      type: 'string',
      description: 'Brief encouraging summary of the review outcome.',
    },
    overall_risk: {
      type: 'string',
      enum: ['low', 'medium', 'high', 'critical'],
    },
    issues: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['file', 'line', 'severity', 'title', 'detail', 'suggestion', 'tags'],
        properties: {
          file: { type: 'string' },
          line: {
            type: ['integer', 'null'],
          },
          severity: {
            type: 'string',
            enum: ['info', 'low', 'medium', 'high', 'critical', 'security'],
          },
          title: { type: 'string' },
          detail: { type: 'string' },
          suggestion: {
            type: ['string', 'null'],
          },
          tags: {
            type: ['array', 'null'],
            items: { type: 'string' },
          },
        },
      },
    },
  },
}

function normalizeReview(parsed) {
  return {
    summary: typeof parsed.summary === 'string' && parsed.summary.trim()
      ? parsed.summary.trim()
      : 'AI review completed',
    overall_risk: ['low', 'medium', 'high', 'critical'].includes(parsed.overall_risk)
      ? parsed.overall_risk
      : 'low',
    issues: parsed.issues
      .filter(issue => issue && typeof issue === 'object' && !Array.isArray(issue))
      .map(issue => ({
        file: typeof issue.file === 'string' && issue.file.trim() ? issue.file.trim() : 'unknown',
        line: Number.isInteger(issue.line) ? issue.line : null,
        severity: ['info', 'low', 'medium', 'high', 'critical', 'security'].includes(issue.severity)
          ? issue.severity
          : 'info',
        title: typeof issue.title === 'string' && issue.title.trim()
          ? issue.title.trim()
          : 'Issue detected',
        detail: typeof issue.detail === 'string' && issue.detail.trim()
          ? issue.detail.trim()
          : 'Issue detected in code review requiring attention.',
        suggestion: typeof issue.suggestion === 'string' && issue.suggestion.trim()
          ? issue.suggestion.trim()
          : null,
        tags: Array.isArray(issue.tags) ? issue.tags.filter(tag => typeof tag === 'string') : null,
      })),
  }
}

const LEGACY_MARKER_PATTERN = /^[ \t]*\*{0,2}\[(SECURITY|CRITICAL|HIGH|MEDIUM|LOW|INFO)\]\*{0,2}[ \t]*\S/im

function parseReviewResponse(text) {
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    // The plain-text parser only makes sense for the legacy "[SEVERITY] title - file:line"
    // format. Running it on broken JSON finds no markers and would report a clean review.
    const legacy = LEGACY_MARKER_PATTERN.test(text) ? extractIssuesFromText(text) : null
    if (!legacy?.issues.length) {
      throw new Error(`AI response was not valid JSON (${error.message}) and is not in the legacy text format`)
    }
    console.warn('Structured review JSON parse failed, falling back to legacy text parser:', error.message)
    return legacy
  }

  if (typeof parsed?.summary !== 'string' || typeof parsed.overall_risk !== 'string' || !Array.isArray(parsed.issues)) {
    throw new Error('AI review JSON must contain a summary, overall_risk, and issues array')
  }
  const review = normalizeReview(parsed)
  if (parsed.issues.length && !review.issues.length) {
    throw new Error('AI review JSON contained no valid issue objects')
  }
  return review
}

function getReviewPrompt(prTitle, prBody, diff, reviewInstructions = '') {
  const system = `Review this pull request from unified diffs only. Assume type checks, linting, and formatting already passed.

Flag only high-confidence issues that can cause production bugs, security exposure, data loss/corruption, crashes, or clear runtime/build failures visible in the diff.

Good findings include:
- Logic errors, wrong conditions, off-by-one mistakes, race/resource problems, infinite loops, and serious performance hotspots.
- SQL/NoSQL injection, XSS, hardcoded secrets, insecure randomness, auth/authz bypasses, and unsafe trust boundaries.
- Critical missing validation/error handling only when it can corrupt data, expose data, or crash an important path.
- Missing imports/undefined symbols only when the changed lines clearly introduce a new symbol that is not imported, declared, auto-imported, globally available, or namespace-qualified.
- Repo convention violations only when the repo-specific instructions explicitly say they matter.

Do not report style, formatting, naming, missing tests/docs, refactors, theoretical risks, type-only issues, unused code, or anything standard linters/type checkers should catch.

Use conservative severities:
- security: active vulnerability or data exposure.
- critical: immediate production failure or data loss.
- high: serious incorrect behavior or likely crash.
- medium: intermittent failure or degraded functionality.
- low/info: rare edge cases or useful non-blocking observations.

Prefer repo-specific instructions over generic assumptions. Combine duplicate root causes. Return all distinct high-confidence findings, or an empty issues array if the diff looks safe. Return only JSON matching the schema.`

  const repoContext = reviewInstructions
    ? `\n\nRepository-specific review instructions:\n${reviewInstructions}\n`
    : ''

  const user = `Pull Request Title: ${prTitle}

Pull Request Description:
${prBody}

Unified Diff (truncated if large):
${diff}
`

  return { system: `${system}${repoContext}`, user }
}

function printLocalJsonReport(report) {
  console.log('AI_REVIEW_JSON_START')
  console.log(JSON.stringify(report, null, 2))
  console.log('AI_REVIEW_JSON_END')
}

function printLocalSummary(parsed, reportPath, report = null) {
  console.log(asMarkdown(parsed, report?.diff_metadata))
  console.log('')
  console.log(`Report: ${reportPath}`)
  if (report) {
    console.log('')
    printLocalJsonReport(report)
  }
}

;(async () => {
  try {
    let reviewContext
    if (isLocalMode) {
      reviewContext = getLocalReviewContext()
    } else {
      const { data: pr } = await octo.pulls.get({ owner, repo, pull_number: prNumber })
      const { data: files } = await octo.pulls.listFiles({
        owner,
        repo,
        pull_number: prNumber,
        per_page: maxReviewFiles,
      })
      const changedFilesCount = pr.changed_files ?? files.length
      const fileListCapped = changedFilesCount > files.length
      if (fileListCapped) {
        console.log(`Review file list capped at ${maxReviewFiles} files for speed.`)
      }
      const safeFiles = filterSafeFiles(files)
      const patch = formatUnifiedPatch(safeFiles, maxDiffChars)
      reviewContext = {
        title: pr.title || '',
        body: pr.body || '',
        diff: patch.diff,
        diffMetadata: {
          totalChangedFiles: changedFilesCount,
          fetchedFiles: files.length,
          reviewedFiles: safeFiles.length,
          excludedFiles: files.length - safeFiles.length,
          fileListCapped,
          maxReviewFiles,
          oversizedFiles: patch.metadata.oversizedFiles,
          diffCappedByBuilder: patch.metadata.diffCappedByBuilder,
          diffTruncated: false,
          originalDiffChars: patch.metadata.originalDiffChars,
          maxDiffChars,
        },
        reviewInstructions: getReviewInstructions(),
        workspaceDir: process.env.GITHUB_WORKSPACE || process.cwd(),
        shouldPostComment: true,
        shouldUpdateCheck: true,
        prNumber,
      }
    }

    const redaction = redactSecrets(reviewContext.diff, { diff: true })
    const secretIssues = secretFindings(redaction.redactions)
    if (secretIssues.length) {
      console.log(`🔑 Redacted ${redaction.redactions.length} credential(s) from the diff; reporting ${secretIssues.length} as findings`)
    }
    const truncatedDiff = truncateWithMetadata(redaction.text, maxDiffChars)
    const diff = truncatedDiff.text
    const diffMetadata = {
      ...reviewContext.diffMetadata,
      diffTruncated: reviewContext.diffMetadata?.diffTruncated || truncatedDiff.truncated,
      originalDiffChars: Math.max(
        reviewContext.diffMetadata?.originalDiffChars || 0,
        truncatedDiff.originalChars,
      ),
      maxDiffChars,
    }

    if (!diff.trim()) {
      const parsed = {
        summary: 'No reviewable code changes were found in the current diff.',
        overall_risk: 'low',
        issues: [],
      }
      const reportFileName = `ai-review-report-${Date.now()}.json`
      const reportPath = `${reviewContext.workspaceDir}/${reportFileName}`
      const fullReport = {
        raw_response: parsed.summary,
        parsed,
        timestamp: new Date().toISOString(),
        model: AI_MODEL,
        provider: AI_PROVIDER,
        mode: isLocalMode ? 'local' : 'github-action',
        diff_metadata: diffMetadata,
      }
      fs.writeFileSync(reportPath, JSON.stringify(fullReport, null, 2))
      if (isLocalMode) {
        printLocalSummary(parsed, reportPath, fullReport)
      } else {
        console.log('AI review passed (no reviewable diff).')
      }
      process.exit(0)
    }

    console.log('🤖 AI Model being used:', AI_MODEL, `(${AI_PROVIDER})`)
    if (reviewContext.reviewInstructions) {
      console.log('📚 Loaded repository-specific review instructions')
    }
    console.log('🔄 Requesting structured review output...')
    const result = await generateReview(provider, {
      model: AI_MODEL,
      prompt: getReviewPrompt(
        redactSecrets(reviewContext.title).text,
        redactSecrets(reviewContext.body).text,
        diff,
        reviewContext.reviewInstructions,
      ),
      schema: reviewResponseSchema,
      maxOutputTokens,
      reasoningEffort,
      temperature: 0,
    })
    console.log('✅ Model call succeeded')
    const text = result.text
    console.log('📝 AI Response length:', text.length)
    
    // Parse structured response, with a text-parser fallback for older model/action behavior.
    const parsed = parseReviewResponse(text)
    console.log('✅ Successfully parsed AI response')
    if (secretIssues.length) {
      // Credentials were removed before the model saw the diff, so add the findings here.
      parsed.issues = [...secretIssues, ...parsed.issues]
      if (parsed.overall_risk !== 'critical') parsed.overall_risk = 'critical'
    }
    console.log(`📊 Found ${parsed.issues.length} issues with overall risk: ${parsed.overall_risk}`)

    // 3) Persist report for auditors (includes both raw text and parsed structure)
    const workspaceDir = reviewContext.workspaceDir
    const reportFileName = `ai-review-report-${Date.now()}.json`
    const reportPath = `${workspaceDir}/${reportFileName}`
    const fullReport = {
      raw_response: text,
      parsed: parsed,
      timestamp: new Date().toISOString(),
      model: AI_MODEL,
      provider: AI_PROVIDER,
      model_options: {
        ...result.usedParams,
        removed_by_compatibility_retry: result.removedParams,
        skipped_by_model_capabilities: result.skippedParams,
      },
      usage: result.usage,
      mode: isLocalMode ? 'local' : 'github-action',
      diff_metadata: diffMetadata,
      redactions: redaction.redactions,
    }
    fs.writeFileSync(reportPath, JSON.stringify(fullReport, null, 2))
    console.log(`AI review report written to: ${reportPath}`)
    console.log(`📄 To download as artifact, add this step to your workflow:`)
    console.log(`   - uses: actions/upload-artifact@v4`)
    console.log(`     with:`)
    console.log(`       name: ai-review-report`)
    console.log(`       path: ${reportFileName}`)

    // 4) Post (or update) a single summary comment
    if (reviewContext.shouldPostComment) {
      const marker = '<!-- ai-code-review-bot -->'
      const bodyMd = `${marker}\n${asMarkdown(parsed, diffMetadata)}\n${marker}`
      const allComments = await octo.paginate(octo.issues.listComments, {
        owner,
        repo,
        issue_number: reviewContext.prNumber,
        per_page: 100,
      })
      const earlierReviews = allComments.filter(comment => comment.body?.startsWith(marker + '\n'))
      let botComment
      if (earlierReviews.length) {
        // User tokens identify their author via /user. The Actions installation
        // token cannot use that endpoint and posts as github-actions[bot].
        try {
          const { data: user } = await octo.users.getAuthenticated()
          botComment = earlierReviews.find(comment => comment.user?.login === user.login)
        } catch (error) {
          if (error.status !== 403) throw error
          botComment = earlierReviews.find(comment => comment.user?.login === 'github-actions[bot]' && comment.user.type === 'Bot')
        }
      }

      if (botComment) {
        await octo.issues.updateComment({
          owner,
          repo,
          comment_id: botComment.id,
          body: truncateComment(bodyMd),
        })
      } else {
        await octo.issues.createComment({
          owner,
          repo,
          issue_number: reviewContext.prNumber,
          body: truncateComment(bodyMd),
        })
      }
    } else {
      printLocalSummary(parsed, reportPath, fullReport)
    }

    // 5) Fail the check if any high-severity/security issues
    const shouldFail = parsed.issues.some(i => failOn.has(i.severity))
    if (shouldFail) {
      console.error(
        'AI review found blocking issues:',
        parsed.issues.filter(i => failOn.has(i.severity)).map(i => i.title),
      )
      process.exit(1)
    } else {
      console.log('AI review passed (no blocking issues).')
    }
  } catch (err) {
    console.error('AI review failed:', err)
    process.exit(1)
  }
})()
