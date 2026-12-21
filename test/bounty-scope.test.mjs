import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  normalizeEntry,
  parseScope,
  inScope,
  simhash,
  hamming,
  dedupeTargets,
  roiScore,
  buildQueue,
} from '../src/lib/bounty/scope.mjs'

test('normalizeEntry accepts strings and objects, rejects junk', () => {
  assert.deepEqual(normalizeEntry('https://a.com/'), { url: 'https://a.com', type: 'web', payout: 0 })
  assert.deepEqual(normalizeEntry({ url: 'https://a.com/x/', payout: '500' }), {
    url: 'https://a.com/x',
    type: 'web',
    payout: 500,
  })
  assert.equal(normalizeEntry('ftp://a.com'), null)
  assert.equal(normalizeEntry('not a url'), null)
  assert.equal(normalizeEntry(undefined), null)
})

test('parseScope normalizes lists and applies policy defaults', () => {
  const scope = parseScope({ program: 'p', in_scope: ['https://a.com'], policy: { allows_automated_scanning: false } })
  assert.equal(scope.program, 'p')
  assert.equal(scope.inScope.length, 1)
  assert.equal(scope.policy.maxRequestsPerSecond, 1)
  assert.equal(scope.policy.allowsAutomatedScanning, false)
  assert.equal(scope.policy.humanSubmissionOnly, true)
  assert.throws(() => parseScope(null), TypeError)
})

test('inScope: subdomain allowed, explicit exclusion wins', () => {
  const scope = parseScope({
    in_scope: ['https://a.com'],
    out_of_scope: ['https://admin.a.com'],
  })
  assert.equal(inScope(scope, 'https://a.com/x'), true)
  assert.equal(inScope(scope, 'https://sub.a.com/'), true)
  assert.equal(inScope(scope, 'https://admin.a.com/'), false)
  assert.equal(inScope(scope, 'https://nota.com/'), false)
  assert.equal(inScope(scope, 'garbage'), false)
})

test('simhash: identical strings hash equal, near-identical stay close', () => {
  const a = simhash('https://a.com/profile?id=1')
  const b = simhash('https://a.com/profile?id=1')
  const c = simhash('https://a.com/profile?id=2')
  assert.equal(hamming(a, b), 0)
  assert.ok(hamming(a, c) <= 6)
  assert.ok(hamming(simhash('https://a.com'), simhash('https://completely-different-host.example')) > 6)
})

test('dedupeTargets collapses near-duplicates keeping the first', () => {
  const kept = dedupeTargets([
    { url: 'https://a.com/profile?id=1' },
    { url: 'https://a.com/profile?id=2' },
    { url: 'https://b.com/' },
  ])
  assert.equal(kept.length, 2)
  assert.equal(kept[0].url, 'https://a.com/profile?id=1')
})

test('roiScore prefers higher payout and punishes deeper paths', () => {
  const shallow = roiScore({ url: 'https://a.com', payout: 500 })
  const deep = roiScore({ url: 'https://a.com/a/b/c/d?x=1', payout: 500 })
  const cheap = roiScore({ url: 'https://a.com', payout: 10 })
  assert.ok(shallow > deep)
  assert.ok(shallow > cheap)
})

test('buildQueue filters to in-scope, dedupes, sorts by ROI descending', () => {
  const scope = parseScope({
    in_scope: [
      { url: 'https://a.com/deep/path/here', payout: 100 },
      { url: 'https://a.com', payout: 1000 },
      { url: 'https://a.com', payout: 1000 },
    ],
  })
  const queue = buildQueue(scope)
  assert.equal(queue.length, 2)
  assert.ok(queue[0].roi >= queue[1].roi)
  assert.equal(queue[0].url, 'https://a.com')
})
