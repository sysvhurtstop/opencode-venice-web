/**
 * Bounty scope parsing and target queue building (pure).
 *
 * A program scope is ingested as JSON or a small structured object and turned
 * into a target queue. In-scope / out-of-scope matching, near-duplicate
 * collapsing (SimHash over the normalized URL), and a simple payout-per-effort
 * ROI score happen here so the CLI stays a thin runner.
 *
 * Everything in this module is pure: no I/O, no network, no clock.
 */

/**
 * Normalize a scope entry into { url, type, payout }.
 * Accepts strings ("https://x.com") or objects ({ url, type, payout }).
 */
export function normalizeEntry(entry) {
  const url = typeof entry === 'string' ? entry : entry?.url
  if (!url || typeof url !== 'string') return null
  let parsed
  try {
    parsed = new URL(url)
  } catch {
    return null
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null
  const path = parsed.pathname.replace(/\/$/, '')
  return {
    url: `${parsed.protocol}//${parsed.host}${path}${parsed.search}`,
    type: (typeof entry === 'object' && entry?.type) || 'web',
    payout: (typeof entry === 'object' && Number(entry.payout)) || 0,
  }
}

/**
 * Parse a program scope: { program, in_scope: [...], out_of_scope: [...] ,
 * policy: { max_requests_per_second, allows_automated_scanning, ... } }.
 * Returns { program, inScope, outOfScope, policy } with normalized entries.
 */
export function parseScope(raw) {
  if (!raw || typeof raw !== 'object') throw new TypeError('scope must be an object')
  const list = (value) => (Array.isArray(value) ? value.map(normalizeEntry).filter(Boolean) : [])
  return {
    program: String(raw.program ?? 'unnamed-program'),
    inScope: list(raw.in_scope),
    outOfScope: list(raw.out_of_scope),
    policy: {
      maxRequestsPerSecond: Number(raw.policy?.max_requests_per_second ?? 1),
      allowsAutomatedScanning: raw.policy?.allows_automated_scanning === true,
      humanSubmissionOnly: raw.policy?.human_submission_only !== false,
    },
  }
}

/**
 * Is a candidate URL in scope? Exact host match or a subdomain of an
 * in-scope host; any path is allowed under an in-scope host. An out-of-scope
 * host match always wins (explicit exclusions).
 */
export function inScope(scope, candidate) {
  let url
  try {
    url = new URL(candidate)
  } catch {
    return false
  }
  const host = url.host
  const matches = (entries) =>
    entries.some((entry) => {
      const entryHost = new URL(entry.url).host
      return host === entryHost || host.endsWith(`.${entryHost}`)
    })
  if (matches(scope.outOfScope)) return false
  return matches(scope.inScope)
}

/**
 * 64-bit SimHash over shingles of the normalized URL string. Near-identical
 * targets (same host, enumerated paths) collapse to one queue entry.
 */
export function simhash(text, { bitCount = 64, shingle = 3 } = {}) {
  const bits = new Array(bitCount).fill(0)
  const normalized = String(text).toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim()
  for (let i = 0; i + shingle <= normalized.length; i++) {
    const gram = normalized.slice(i, i + shingle)
    let hash = 2166136261
    for (const byte of Buffer.from(gram, 'utf8')) {
      hash ^= byte
      hash = Math.imul(hash, 16777619)
    }
    for (let bit = 0; bit < bitCount; bit++) {
      if ((hash >>> 0) & (1 << (bit % 32))) bits[bit] += 1
      else bits[bit] -= 1
    }
  }
  let value = 0n
  for (let bit = 0; bit < bitCount; bit++) if (bits[bit] > 0) value |= 1n << BigInt(bit)
  return value
}

/** Hamming distance between two simhash values. */
export function hamming(a, b) {
  let distance = 0
  let diff = a ^ b
  while (diff) {
    distance += Number(diff & 1n)
    diff >>= 1n
  }
  return distance
}

/**
 * Collapse near-duplicate targets (simhash distance <= threshold) keeping the
 * first (highest-priority) occurrence.
 */
export function dedupeTargets(targets, { maxDistance = 6 } = {}) {
  const kept = []
  for (const target of targets) {
    const hash = simhash(target.url)
    if (!kept.some((existing) => hamming(existing._hash, hash) <= maxDistance)) {
      kept.push({ ...target, _hash: hash })
    }
  }
  return kept.map(({ _hash, ...target }) => target)
}

/**
 * ROI score: expected payout per unit of effort. Effort is a coarse proxy —
 * a wider path depth and query surface costs more; `web` targets cost less
 * than heavier types. Higher is better.
 */
export function roiScore(target) {
  const url = new URL(target.url)
  const depth = url.pathname.split('/').filter(Boolean).length
  const effort = 1 + depth * 0.5 + (url.search ? 1 : 0) + (target.type === 'web' ? 0 : 1)
  const payout = Math.max(0, Number(target.payout) || 0)
  return payout / effort
}

/**
 * Build the target queue: in-scope only, deduped, sorted by ROI descending.
 */
export function buildQueue(scope) {
  return dedupeTargets(scope.inScope.filter((target) => inScope(scope, target.url)))
    .map((target) => ({ ...target, roi: roiScore(target) }))
    .sort((a, b) => b.roi - a.roi)
}
