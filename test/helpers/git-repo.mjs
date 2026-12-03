// Creates throwaway git repositories for exercising `--local` mode.
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { tempDir } from './run-action.mjs'

const git = (cwd, ...args) =>
  execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env, // git needs SystemRoot/USERPROFILE/etc. on Windows
      HOME: cwd, // ignore the developer's global git config
      XDG_CONFIG_HOME: cwd,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_COUNT: '1', // keep LF line endings so diff assertions are exact
      GIT_CONFIG_KEY_0: 'core.autocrlf',
      GIT_CONFIG_VALUE_0: 'false',
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.com',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.com',
    },
  }).trim()

function writeFiles(root, files) {
  for (const [name, content] of Object.entries(files)) {
    const full = path.join(root, name)
    if (content === null) {
      fs.rmSync(full, { force: true })
      continue
    }
    fs.mkdirSync(path.dirname(full), { recursive: true })
    fs.writeFileSync(full, content)
  }
}

/**
 * Build a repo with a `main` branch containing `base` files and a `feature`
 * branch (checked out) that applies `changes` (null deletes a file).
 */
export function createRepo({ base = { 'README.md': '# demo\n' }, changes = {}, uncommitted = {} } = {}) {
  const root = tempDir('ai-review-repo-')
  git(root, 'init', '-q', '-b', 'main')
  writeFiles(root, base)
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '-m', 'base')
  git(root, 'checkout', '-q', '-b', 'feature')
  if (Object.keys(changes).length) {
    writeFiles(root, changes)
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'feature work')
  }
  writeFiles(root, uncommitted)
  return { root, git: (...args) => git(root, ...args) }
}
