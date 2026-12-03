#!/usr/bin/env node
// Cross-platform test launcher (avoids `VAR=x cmd` syntax that fails on Windows).
//
//   node test/run.mjs                     regression + scorer tests (must always pass)
//   node test/run.mjs --dist              same, against the bundled dist/index.js
//   node test/run.mjs --strict test/known-issues.test.mjs
//                                         enhancement backlog as real tests (fail until implemented)
//   node test/run.mjs [files...]          run specific test files
//   node test/run.mjs --watch             re-run on change
// Any other --flag is passed to `node --test` (e.g. --test-name-pattern=ENH-05, --test-reporter=tap).
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const args = process.argv.slice(2)
const env = { ...process.env }
const passthrough = []
const files = []

for (const arg of args) {
  if (arg === '--dist') env.ACTION_ENTRY = 'dist'
  else if (arg === '--strict') env.STRICT_KNOWN_ISSUES = '1'
  else if (arg.startsWith('--')) passthrough.push(arg)
  else files.push(arg)
}
if (!files.length) {
  // known-issues.test.mjs is the enhancement backlog: it fails by design, so it
  // only runs when asked for explicitly (npm run test:known-issues).
  files.push(
    ...fs
      .readdirSync(here)
      .filter(f => f.endsWith('.test.mjs') && f !== 'known-issues.test.mjs')
      .sort()
      .map(f => path.join(here, f)),
  )
}
if (!passthrough.some(a => a.startsWith('--test-reporter'))) passthrough.push('--test-reporter=spec')

console.log(`Testing ${env.ACTION_ENTRY === 'dist' ? 'dist/index.js' : 'src/review.js'}${env.STRICT_KNOWN_ISSUES ? ' (strict known issues)' : ''}`)
const result = spawnSync(process.execPath, ['--test', ...passthrough, ...files], { stdio: 'inherit', env })
process.exit(result.status ?? 1)
