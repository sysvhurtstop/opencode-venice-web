/**
 * End-to-end tests for the bounty CLI runner: scope template generation and
 * a graceful run when `opencode` is not installed (findings stay empty, the
 * summary is still written, exit 0).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

const cli = new URL('../src/bounty.mjs', import.meta.url).pathname

test('--init-scope writes an editable template', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'bounty-cli-'))
  const scope = path.join(dir, 'scope.json')
  const run = spawnSync(process.execPath, [cli, '--init-scope', scope], { encoding: 'utf8' })
  assert.equal(run.status, 0, run.stderr)
  const parsed = JSON.parse(readFileSync(scope, 'utf8'))
  assert.equal(parsed.policy.human_submission_only, true)
  assert.ok(Array.isArray(parsed.in_scope))
})

test('run without opencode degrades gracefully and still writes the summary', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'bounty-cli-'))
  const scope = path.join(dir, 'scope.json')
  spawnSync(process.execPath, [cli, '--init-scope', scope])
  const out = path.join(dir, 'findings')
  const env = { ...process.env, PATH: '/nonexistent' } // no opencode on PATH
  const run = spawnSync(process.execPath, [cli, '--scope', scope, '--out', out], { encoding: 'utf8', env })
  assert.equal(run.status, 0, run.stderr)
  assert.ok(existsSync(path.join(out, 'summary.md')))
  const summary = readFileSync(path.join(out, 'summary.md'), 'utf8')
  assert.ok(summary.includes('No auto-submission'))
})

test('run without --scope exits non-zero with usage', () => {
  const run = spawnSync(process.execPath, [cli], { encoding: 'utf8' })
  assert.equal(run.status, 1)
  assert.ok(run.stderr.includes('--init-scope'))
})
