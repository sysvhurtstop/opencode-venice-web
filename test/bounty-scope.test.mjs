/**
 * Unit tests for the bounty scope module: parsing, in-scope matching,
 * simhash dedup and the ROI-ordered queue.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  parseScope,
  inScope,
  simhash,
  hamming,
  dedupeTargets,
  roiScore,
  buildQueue,
} from '../src/lib/bounty/scope.mjs'

const SCOPE = parseScope({
  program: 'acme',
  in_scope: ['https://acme.example', 'https://api.acme.example', { url: 'https://shop.acme.example/checkout', payout: 500 }],
  out_of_scope: ['https://blog.acme.example'],
  policy: { max_requests_per_second: 2, allows_automated_scanning: true },
})

test('parseScope normalizes entries and defaults policy conservatively', () => {
  assert.equal(SCOPE.program, 'acme')
  assert.equal(SCOPE.inScope.length, 3)
  assert.equal(SCOPE.inScope[2].payout, 500)
  assert.equal(SCOPE.policy.maxRequestsPerSecond, 2)
  assert.equal(SCOPE.policy.allowsAutomatedScanning, true)
  const strict = parseScope({ in_scope: ['https://x.example'] })
  assert.equal(strict.policy.allowsAutomatedScanning, false)
  assert.equal(strict.policy.humanSubmissionOnly, true)
})

test('parseScope rejects malformed scope and entries', () => {
  assert.throws(() => parseScope(null), TypeError)
  assert.throws(() => parseScope('nope'), TypeError)
  const partial = parseScope({ in_scope: ['https://ok.example', 'not a url', 'ftp://x'] })
  assert.equal(partial.inScope.length, 1)
})

test('inScope matches exact hosts and subdomains, respects exclusions', () =>
{
  assert.equal(inScope(SCOPE, 'https://acme.example/login'), true)
  assert.equal(inScope(SCOPE, 'https://deep.api.acme.example/v2'), true)
  assert.equal(inScope(SCOPE, 'https://shop.acme.example/checkout/pay'), true)
  assert.equal(inScope(SCOPE, 'https://blog.acme.example'), false)
  assert.equal(inScope(SCOPE, 'https://evil.example'), false)
  assert.equal(inScope(SCOPE, 'not a url'), false)
})

test('simhash is stable and distance-sensitive', () => {
  const a = simhash('https://shop.acme.example/checkout/item?id=1')
  const b = simhash('https://shop.acme.example/checkout/item?id=2')
  const c = simhash('https://api.acme.example/v2/users')
  assert.equal(hamming(a, a), 0)
  assert.ok(hamming(a, b) < hamming(a, c))
})

test('dedupeTargets collapses near-identical URLs keeping the first', () => {
  const targets = [
    { url: 'https://shop.acme.example/checkout' , payout: 100 },
    { url: 'https://shop.acme.example/checkout/', payout: 999 },
  ]
  const deduped = dedupeTargets(targets)
  assert.equal(deduped.length, 1)
  assert.equal(deduped[0].payout, 100)
})

test('roiScore prefers higher payout and lower effort', () => {
  const cheap = roiScore({ url: 'https://a.example', type: 'web', payout: 500 })
  const costly = roiScore({ url: 'https://a.example/deep/path/here?x=1', type: 'api', payout: 500 })
  assert.ok(cheap > costly)
  assert.equal(roiScore({ url: 'https://a.example' }), 0)
})

test('buildQueue is in-scope, deduped and ROI-ordered', () => {
  const queue = buildQueue(SCOPE)
  assert.ok(queue.length >= 2)
  const rois = queue.map((target) => target.roi)
  assert.deepEqual(rois, [...rois].sort((a, b) => b - a))
})
