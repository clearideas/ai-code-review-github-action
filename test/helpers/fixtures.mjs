// Builders for realistic GitHub payloads used across tests, re-exporting the
// review structure and the per-provider model payload builders so tests can
// import everything from one place.
export * from './fixtures-review.mjs'
export * from './fixtures-openai.mjs'
export * from './fixtures-anthropic.mjs'

/** Build a pulls.listFiles entry whose `patch` adds the given lines. */
export function addedFile(filename, lines, { status = 'added', startLine = 1 } = {}) {
  const body = lines.map(l => `+${l}`).join('\n')
  return {
    filename,
    status,
    additions: lines.length,
    deletions: 0,
    changes: lines.length,
    patch: `@@ -0,0 +${startLine},${lines.length} @@\n${body}`,
  }
}

/** Build a pulls.listFiles entry with an explicit raw unified-diff patch. */
export function rawPatchFile(filename, patch, extra = {}) {
  return { filename, status: 'modified', additions: 1, deletions: 1, changes: 2, patch, ...extra }
}

/** A file entry the way GitHub returns binaries / very large diffs: no `patch`. */
export function fileWithoutPatch(filename, extra = {}) {
  return { filename, status: 'modified', additions: 5000, deletions: 0, changes: 5000, ...extra }
}

/**
 * Build a pulls.listFiles entry for a modified file from hunk lines that start
 * with ' ' (context), '+' (added) or '-' (removed). Header counts are computed.
 * @param {string} filename
 * @param {number} oldStart first old-file line number of the hunk
 * @param {number} newStart first new-file line number of the hunk
 * @param {string[]} lines
 */
export function modifiedFile(filename, oldStart, newStart, lines) {
  const oldCount = lines.filter(l => !l.startsWith('+')).length
  const newCount = lines.filter(l => !l.startsWith('-')).length
  const additions = lines.filter(l => l.startsWith('+')).length
  const deletions = lines.filter(l => l.startsWith('-')).length
  return {
    filename,
    status: 'modified',
    additions,
    deletions,
    changes: additions + deletions,
    patch: `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@\n${lines.join('\n')}`,
  }
}
