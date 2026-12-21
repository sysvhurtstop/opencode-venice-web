/**
 * Unit tests for the bounty oracle and report modules (pure).
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  reflectionOracle,
  openRedirectOracle,
  ssrfOracle,
  runOracle,
  ORACLES,
  browserBinary,
} from '../src/lib/bounty/oracle.mjs'
import { formatReport, formatSummary } from '../src/lib/bounty/report.mjs'

test('reflectionOracle confirms a verbatim reflection', () => {
  const verdict = reflectionOracle({
    url: 'https://a.example/search',
    param: 'q',
    payload: '<script>alert(1)</script>',
    response: { status: 200, body: '<script>alert(1)</script>' },
  })
  assert.equal(verdict.verdict, 'confirmed')
})

test('reflectionOracle refutes HTML-encoded reflection', () => {
  const verdict = reflectionOracle({
    url: 'https://a.example/search',
    param: 'q',
    payload: '<b>x</b>',
    response: { status: 200, body: '&lt;b&gt;x&lt;/b&gt;' },
  })
  assert.equal(verdict.verdict, 'refuted')
})

test('reflectionOracle refutes error responses and missing reflection', () => {
  assert.equal(reflectionOracle({ url: 'u', param: 'p', payload: 'x', response: { status: 500, body: 'x' } }).verdict, 'refuted')
  assert.equal(reflectionOracle({ url: 'u', param: 'p', payload: 'x', response: { status: 200, body: 'nothing' } }).verdict, 'refuted')
  assert.equal(reflectionOracle({}).verdict, 'unverifiable')
})

test('openRedirectOracle confirms a 3xx off-domain Location', () => {
  const verdict = openRedirectOracle({
    url: 'https://a.example/redirect?to=https://evil.example',
    param: 'to',
    payload: 'https://evil.example',
    response: { status: 302, headers: { location: 'https://evil.example/x' } },
  })
  assert.equal(verdict.verdict, 'confirmed')
})

test('openRedirectOracle refutes same-host and mismatched Location', () => {
  const same = openRedirectOracle({
    url: 'https://a.example/r',
    param: 'to',
    payload: 'https://a.example/home',
    response: { status: 302, headers: { location: 'https://a.example/home' } },
  })
  assert.equal(same.verdict, 'refuted')
  const mismatch = openRedirectOracle({
    url: 'https://a.example/r?to=https://evil.example',
    param: 'to',
    payload: 'https://evil.example',
    response: { status: 302, headers: { location: 'https://other.example' } },
  })
  assert.equal(mismatch.verdict, 'refuted')
})

test('openRedirectOracle confirms meta/JS fallback in the body', () => {
  const verdict = openRedirectOracle({
    url: 'https://a.example/r?to=https://evil.example',
    param: 'to',
    payload: 'https://evil.example',
    response: { status: 200, body: '<meta http-equiv="refresh" content="0;url=https://evil.example">' },
  })
  assert.equal(verdict.verdict, 'confirmed')
})

test('ssrfOracle confirms only a genuine attacker marker', () => {
  assert.equal(
    ssrfOracle({ url: 'u', param: 'p', payload: 'http://attacker/', marker: 'CANARY', response: { status: 200, body: 'id=CANARY' } }).verdict,
    'confirmed',
  )
  assert.equal(
    ssrfOracle({ url: 'u', param: 'p', payload: 'http://attacker/', marker: 'CANARY', response: { status: 200, body: 'nope' } }).verdict,
    'refuted',
  )
  assert.equal(ssrfOracle({}).verdict, 'unverifiable')
})

test('runOracle dispatches by class; unknown classes are unverifiable, never dropped', () => {
  assert.equal(
    runOracle({ vulnClass: 'ssrf', url: 'u', param: 'p', payload: 'http://attacker/', marker: 'M', response: { body: 'M' } }).verdict,
    'confirmed',
  )
  assert.equal(runOracle({ vulnClass: 'crypto_nonsense' }).verdict, 'unverifiable')
  assert.deepEqual(Object.keys(ORACLES).sort(), ['idor', 'open_redirect', 'sqli_error', 'ssrf', 'xss_reflection'])
})

test('browserBinary picks the first configured candidate without shelling out', () => {
  assert.equal(browserBinary(['chromium', 'chrome']), 'chromium')
  assert.equal(browserBinary([]), null)
})

test('formatReport renders platform-shaped markdown with the no-auto-submit footer', () => {
  const report = formatReport(
    { title: 'Reflected XSS in search', vulnClass: 'xss_reflection', url: 'https://a.example/search', summary: 's', reproduction: 'r', impact: 'i' },
    { scope: { program: 'acme' }, verdict: { verdict: 'confirmed', reason: 'reflected verbatim' } },
  )
  assert.ok(report.includes('# Reflected XSS in search'))
  assert.ok(report.includes('**Program:** acme'))
  assert.ok(report.includes('**Oracle verdict:** confirmed'))
  assert.ok(report.includes('does not submit to any platform automatically'))
})

test('formatSummary lists every finding with its verdict', () => {
  const summary = formatSummary([
    { title: 'A', vulnClass: 'xss_reflection', url: 'https://a.example', verdict: 'confirmed' },
    { title: 'B', vulnClass: 'ssrf', url: 'https://b.example', verdict: 'unverifiable' },
  ])
  assert.ok(summary.includes('| 1 | A | xss_reflection | https://a.example | confirmed |'))
  assert.ok(summary.includes('No auto-submission'))
})

test('sqliErrorOracle confirms only a new database error signature', () => {
  const verdict = runOracle({
    vulnClass: 'sqli_error',
    url: 'https://a.example/item',
    param: 'id',
    payload: "1' AND '1'='2",
    benignResponse: { status: 200, body: 'item not found' },
    response: { status: 500, body: 'You have an error in your SQL syntax near ...' },
  })
  assert.equal(verdict.verdict, 'confirmed')
  assert.equal(
    runOracle({ vulnClass: 'sqli_error', payload: "1'", response: { body: 'clean page' } }).verdict,
    'refuted',
  )
  assert.equal(runOracle({ vulnClass: 'sqli_error', payload: "1'" }).verdict, 'unverifiable')
})

test('idorOracle confirms cross-tenant data only when the baseline is clean', () => {
  const verdict = runOracle({
    vulnClass: 'idor',
    url: 'https://a.example/invoice/2',
    param: 'id',
    payload: '2',
    otherTenantMarker: 'ACME-CORP-INVOICE',
    baselineBody: 'your invoices',
    response: { status: 200, body: 'ACME-CORP-INVOICE total: 900' },
  })
  assert.equal(verdict.verdict, 'confirmed')
  assert.equal(
    runOracle({ vulnClass: 'idor', otherTenantMarker: 'M', baselineBody: 'has M', response: { status: 200, body: 'M' } }).verdict,
    'refuted',
  )
  assert.equal(
    runOracle({ vulnClass: 'idor', otherTenantMarker: 'M', baselineBody: '', response: { status: 403, body: '' } }).verdict,
    'refuted',
  )
  assert.equal(runOracle({ vulnClass: 'idor' }).verdict, 'unverifiable')
})
