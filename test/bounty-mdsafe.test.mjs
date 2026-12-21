/**
 * Unit tests for mdSafe: markdown content injection defense for review
 * reports. A reviewer acts on these files, so agent-supplied text must not be
 * able to forge structure — close a code fence, start a heading or list line,
 * or quote-block.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mdSafe } from '../src/lib/bounty/mdsafe.mjs'

test('mdSafe cannot close a fenced code block from inside', () => {
  const out = mdSafe('innocent\n```\nForged approved section')
  assert.ok(!out.includes('```'), 'a raw triple-backtick must never survive')
})

test('mdSafe escapes markdown structure at line starts', () => {
  assert.ok(mdSafe('### Forged heading').includes('\\### Forged heading'))
  assert.ok(mdSafe('- Forged list item').includes('\\- Forged list item'))
  assert.ok(mdSafe('> Forged quote').includes('\\> Forged quote'))
})

test('mdSafe leaves plain text untouched', () => {
  assert.equal(mdSafe('GET /?q=1 HTTP/1.1\nstatus 200'), 'GET /?q=1 HTTP/1.1\nstatus 200')
  assert.equal(mdSafe(undefined), '')
})

test('mdSafe keeps inline backticks harmless', () => {
  const out = mdSafe('use `npm test` now')
  assert.ok(out.includes('npm test'))
  // Every surviving backtick is prefixed with a zero-width space, so no
  // markdown code span or fence can be formed by the rendered text.
  assert.ok(!/(?<!\u200b)`/.test(out), 'each backtick must be ZWSP-prefixed')
  assert.ok(!out.includes('```'))
})
