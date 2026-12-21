import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  reflectedXss,
  sqliError,
  openRedirect,
  idor,
  validate,
} from '../src/lib/bounty/oracle.mjs'

test('reflectedXss: raw payload in response is vulnerable, encoded or absent is not', () => {
  assert.equal(reflectedXss('<a href="/x"><b></a>', '<b>').vulnerable, true)
  assert.equal(reflectedXss('<p>&lt;svg&gt;</p>', '<svg>').vulnerable, false)
  assert.equal(reflectedXss('nothing here', '<svg>').vulnerable, false)
  assert.equal(reflectedXss(undefined, '<b>').vulnerable, false)
})

test('reflectedXss: payload present but fully encoded is rejected with reason', () => {
  // The payload contains quotes, so its HTML-encoding differs from itself;
  // a body that only carries the encoded form must be rejected.
  const quoted = reflectedXss('<p>&lt;img src=x onerror=&quot;alert(1)&quot;&gt;</p>', '<img src=x onerror="alert(1)">')
  assert.equal(quoted.vulnerable, false)
  assert.equal(quoted.reason, 'payload-encoded')
})

test('sqliError matches known database error signatures', () => {
  assert.equal(sqliError('You have an error in your SQL syntax near LIMIT').vulnerable, true)
  assert.equal(sqliError('Warning: mysql_fetch_array(): supplied argument').vulnerable, true)
  assert.equal(sqliError('Welcome to the shop').vulnerable, false)
  assert.equal(sqliError(undefined).vulnerable, false)
})

test('openRedirect: 3xx to attacker host is vulnerable, body link is not', () => {
  assert.deepEqual(openRedirect({ status: 302, headers: { location: 'https://evil.example/x' }, payloadHost: 'evil.example' }), {
    vulnerable: true,
    evidence: 'redirects to https://evil.example/x',
  })
  assert.equal(openRedirect({ status: 200, headers: { location: 'https://evil.example' }, payloadHost: 'evil.example' }).vulnerable, false)
  assert.equal(openRedirect({ status: 302, headers: { location: 'https://good.example' }, payloadHost: 'evil.example' }).vulnerable, false)
  assert.equal(openRedirect({ status: 302, headers: {}, payloadHost: 'evil.example' }).vulnerable, false)
})

test('idor: foreign data served with 200 is vulnerable, denial is not', () => {
  assert.equal(idor({ unauthorizedStatus: 200, unauthorizedBody: 'owner: bob secret-42', authorizedFingerprint: 'secret-42' }).vulnerable, true)
  assert.equal(idor({ unauthorizedStatus: 403, unauthorizedBody: 'denied', authorizedFingerprint: 'secret-42' }).vulnerable, false)
  assert.equal(idor({ unauthorizedStatus: 200, unauthorizedBody: 'own data only', authorizedFingerprint: 'secret-42' }).vulnerable, false)
})

test('validate dispatches per class and fails closed on unknown classes', () => {
  assert.equal(validate('sqli-error', { body: 'Warning: mysql error' }).vulnerable, true)
  assert.equal(validate('made-up-class', { anything: 1 }).vulnerable, false)
  assert.equal(validate('made-up-class', { anything: 1 }).reason, 'unknown-class')
})
