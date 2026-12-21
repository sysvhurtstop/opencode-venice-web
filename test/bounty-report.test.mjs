import { test } from 'node:test'
import assert from 'node:assert/strict'
import { formatReport, summarizeRun } from '../src/lib/bounty/report.mjs'

const finding = {
  id: 'F-001',
  vulnClass: 'reflected-xss',
  target: 'https://a.com/search?q=<b>',
  request: 'GET /search?q=<b> HTTP/1.1',
  oracle: { vulnerable: true, evidence: 'reflected raw payload: <b>' },
  severity: 'medium',
}

test('formatReport produces a human-review markdown report', () => {
  const report = formatReport(finding)
  assert.equal(report.id, 'F-001')
  assert.equal(report.submissionMode, 'human-review')
  assert.match(report.title, /Reflected XSS on a\.com/)
  assert.match(report.markdown, /human review only/)
  assert.match(report.markdown, /reflected raw payload: <b>/)
})

test('formatReport rejects findings the oracle did not validate', () => {
  assert.throws(() => formatReport({ ...finding, oracle: { vulnerable: false, reason: 'x' } }), TypeError)
  assert.throws(() => formatReport({ ...finding, id: undefined }), TypeError)
  assert.throws(() => formatReport(null), TypeError)
})

test('summarizeRun lists findings and rejected counts', () => {
  const text = summarizeRun({ program: 'demo', findings: [finding], rejected: 7 })
  assert.match(text, /Validated findings: 1/)
  assert.match(text, /Rejected candidates.*: 7/)
  assert.match(text, /F-001: Reflected XSS on a\.com/)
  assert.match(text, /No report is submitted/)
  assert.match(text, /submit it yourself/)
  assert.match(text, /F-001: Reflected XSS on a\.com/)
})
