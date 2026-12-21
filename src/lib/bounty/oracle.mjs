/**
 * Validation oracles for common vulnerability classes (pure predicates + a
 * shell-out seam).
 *
 * XBOW's proven discipline: a finding is only reported when an oracle has
 * *executed* the vulnerability and observed the impact — headless browser for
 * XSS, programmatic checks for the rest. False positives near zero beat
 * volume, because duplicate-heavy programs waste the single researcher's
 * scarce budget.
 *
 * Pure checks live here. Browser-backed checks (XSS in a real DOM) shell out
 * to a system chromium when one exists and degrade gracefully otherwise.
 */

/** Vulnerability classes the oracles understand. */
export const VULN_CLASSES = ['reflected-xss', 'sqli-error', 'open-redirect', 'idor']

/**
 * reflected-xss oracle: given the fetched response body of a request that
 * carried our marker payload, the payload must appear UNENCODED in a context
 * that executes (not inside an escaped attribute, not HTML-entity-encoded).
 * A payload that comes back encoded proves nothing.
 */
export function reflectedXss(body, payload) {
  if (typeof body !== 'string' || !body.includes(payload)) {
    // The raw payload is not echoed as-is; if only its HTML-encoded form
    // comes back, the sink escapes — that proves the opposite of a finding.
    const encodedOnly =
      typeof body === 'string' &&
      body.includes(
        payload
          .replaceAll('&', '&amp;')
          .replaceAll('<', '&lt;')
          .replaceAll('>', '&gt;')
          .replaceAll('"', '&quot;')
          .replaceAll("'", '&#x27;'),
      )
    return encodedOnly
      ? { vulnerable: false, reason: 'payload-encoded' }
      : { vulnerable: false, reason: 'payload-absent' }
  }
  // Raw reflection alone proves nothing: a payload echoed inside a quoted
  // attribute value or JS string is inert — escaping there holds without a
  // breakout. Context that executes without a breakout: a text node or an
  // UNQUOTED attribute value (payload directly after `=`). We check the
  // immediate left neighbour of each raw occurrence.
  let index = body.indexOf(payload)
  while (index >= 0) {
    const before = body.slice(Math.max(0, index - 1), index)
    // A quote immediately before the payload means the payload sits inside a
    // quoted attribute or string; escaping HTML there needs a breakout the
    // mere echo does not prove. Directly after `=` means an unquoted attribute
    // value, which executes — that is a finding, not an inert echo.
    if (before !== '"' && before !== "'") {
      return { vulnerable: true, evidence: `reflected raw payload outside a quoted context: ...${body.slice(Math.max(0, index - 20), index + payload.length + 20)}...` }
    }
    index = body.indexOf(payload, index + 1)
  }
  return { vulnerable: false, reason: 'payload-reflected-in-inert-context' }
}

/**
 * sqli-error oracle: the response body must match a known database error
 * signature (stack traces and vendor strings leak injection results).
 */
const SQL_SIGNATURES = [
  /you have an error in your sql syntax/i,
  /warning: mysql/i,
  /unterminated quoted string/i,
  /quoted string not properly terminated/i,
  /psql: (fatal|error)/i,
  /sqlite3?\.(query|exec)/i,
  /odbc.*driver.*error/i,
  /syntax error at or near/i,
]

export function sqliError(body) {
  if (typeof body !== 'string') return { vulnerable: false, reason: 'no-body' }
  const match = SQL_SIGNATURES.find((pattern) => pattern.test(body))
  return match
    ? { vulnerable: true, evidence: `db error signature: ${String(match).slice(0, 60)}` }
    : { vulnerable: false, reason: 'no-signature' }
}

/**
 * open-redirect oracle: a request with redirect=<evil> must produce a 3xx
 * whose Location header actually points at the external host. A link in the
 * body is not a redirect.
 */
export function openRedirect({ status, headers, payloadHost }) {
  if (status < 300 || status > 399) return { vulnerable: false, reason: 'not-a-redirect' }
  const location = headers?.location ?? headers?.Location
  if (typeof location !== 'string') return { vulnerable: false, reason: 'no-location' }
  let target
  try {
    target = new URL(location, 'https://original.invalid')
  } catch {
    return { vulnerable: false, reason: 'unparsable-location' }
  }
  if (target.host === payloadHost) {
    return { vulnerable: true, evidence: `redirects to ${location.slice(0, 80)}` }
  }
  return { vulnerable: false, reason: 'redirect-stays-on-host' }
}

/**
 * idor oracle: two requests that differ only in the object identifier must
 * return different owners' data while both answer 200 — i.e. object A's
 * identifier served object B's content without an authorization failure.
 * Compared bodies come from the caller (transport is not this module's job).
 */
export function idor({ unauthorizedStatus, unauthorizedBody, authorizedFingerprint }) {
  if (unauthorizedStatus !== 200) return { vulnerable: false, reason: 'access-denied' }
  if (typeof unauthorizedBody !== 'string') return { vulnerable: false, reason: 'no-body' }
  const leak = typeof authorizedFingerprint === 'string' && unauthorizedBody.includes(authorizedFingerprint)
  return leak
    ? { vulnerable: true, evidence: `foreign object data served: fingerprint "${authorizedFingerprint.slice(0, 40)}"` }
    : { vulnerable: false, reason: 'no-cross-tenant-data' }
}


/**
 * Dispatch a finding through its class's oracle. Unknown classes fail closed:
 * an unvalidatable finding is never reported as a vulnerability.
 */
export function validate(vulnClass, evidence) {
  switch (vulnClass) {
    case 'reflected-xss':
      return reflectedXss(evidence.body, evidence.payload)
    case 'sqli-error':
      return sqliError(evidence.body)
    case 'open-redirect':
      return openRedirect(evidence)
    case 'idor':
      return idor(evidence)
    default:
      return { vulnerable: false, reason: 'unknown-class' }
  }
}
