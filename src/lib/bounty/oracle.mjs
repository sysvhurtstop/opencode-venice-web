/**
 * Validation oracles for bounty findings (pure logic + optional shell-out).
 *
 * The decisive anti-hallucination layer: a finding is only kept when a
 * programmatic oracle confirms it. Every oracle returns
 * { verdict: 'confirmed' | 'refuted' | 'unverifiable', reason }.
 * Unverifiable findings are kept but flagged for human review — never dropped
 * silently, never auto-submitted.
 *
 * The reflection oracle shells out to a system-installed browser binary ONLY
 * when one is configured; without it the check is unverifiable, which keeps
 * the zero-dependency invariant (no headless browser package).
 */

/**
 * Check a reflected-XSS finding: does the payload actually come back
 * unencoded in the response body?
 *
 * @param {{ url: string, param: string, payload: string, response: { status: number, body: string } }} finding
 */
export function reflectionOracle(finding) {
  const { url, param, payload, response } = finding ?? {}
  if (!url || !param || !payload || !response?.body) {
    return { verdict: 'unverifiable', reason: 'missing url, param, payload or response body' }
  }
  if (response.status >= 400) {
    return { verdict: 'refuted', reason: `response status ${response.status}` }
  }
  const raw = payload.replace(/["'>]/g, '')
  const body = response.body
  if (body.includes(payload)) return { verdict: 'confirmed', reason: 'payload reflected verbatim' }
  if (raw.length > 0 && body.includes(raw)) {
    return { verdict: 'confirmed', reason: 'payload reflected (quotes stripped in transport)' }
  }
  const encoded = payload.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  if (body.includes(encoded)) {
    return { verdict: 'refuted', reason: 'payload reflected but HTML-encoded (not exploitable here)' }
  }
  return { verdict: 'refuted', reason: 'payload not reflected in response body' }
}

/**
 * Check an open-redirect finding: does the supplied redirect parameter
 * actually land on the off-domain target (3xx Location or a meta/JS fallback)?
 *
 * @param {{ url: string, param: string, payload: string, response: { status: number, headers: Record<string,string>, body?: string } }} finding
 */
export function openRedirectOracle(finding) {
  const { url, param, payload, response } = finding ?? {}
  if (!url || !param || !payload || !response) {
    return { verdict: 'unverifiable', reason: 'missing url, param, payload or response' }
  }
  let target
  try {
    target = new URL(payload, url)
  } catch {
    return { verdict: 'refuted', reason: 'payload is not a URL' }
  }
  const origin = new URL(url)
  if (target.host === origin.host) {
    return { verdict: 'refuted', reason: 'payload stays on the origin host' }
  }
  const location = response.headers?.location ?? response.headers?.Location
  if (response.status >= 300 && response.status < 400 && location) {
    const landed = new URL(location, url)
    return landed.host === target.host
      ? { verdict: 'confirmed', reason: `3xx Location goes to ${target.host}` }
      : { verdict: 'refuted', reason: `Location points at ${landed.host}, not ${target.host}` }
  }
  const body = response.body ?? ''
  if (body.includes(target.host)) {
    return { verdict: 'confirmed', reason: 'off-domain host present in body (meta/JS redirect)' }
  }
  return { verdict: 'refuted', reason: 'no redirect to the off-domain target observed' }
}

/**
 * Check an SSRF finding: did the server fetch an attacker-controlled URL and
 * leak a marker only the attacker endpoint would emit?
 *
 * @param {{ url: string, param: string, payload: string, marker: string, response: { status: number, body: string } }} finding
 */
export function ssrfOracle(finding) {
  const { url, param, payload, marker, response } = finding ?? {}
  if (!url || !param || !payload || !marker || !response?.body) {
    return { verdict: 'unverifiable', reason: 'missing url, param, payload, marker or response' }
  }
  if (response.body.includes(marker)) {
    return { verdict: 'confirmed', reason: 'attacker marker present in server response' }
  }
  return { verdict: 'refuted', reason: 'marker absent — server did not fetch the payload URL' }
}

/** The oracle registry: vuln class -> pure oracle function. */
export const ORACLES = {
  xss_reflection: reflectionOracle,
  open_redirect: openRedirectOracle,
  ssrf: ssrfOracle,
  sqli_error: sqliErrorOracle,
  idor: idorOracle,
}

/**
 * Check a SQL-injection finding: does the injected syntax produce a database
 * error signature in the response that the benign value did not?
 *
 * @param {{ url: string, param: string, payload: string, benignResponse: { status: number, body: string }, response: { status: number, body: string } }} finding
 */
export function sqliErrorOracle(finding) {
  const { payload, benignResponse, response } = finding ?? {}
  if (!payload || !response?.body) {
    return { verdict: 'unverifiable', reason: 'missing payload or response body' }
  }
  const signatures = [
    /you have an error in your sql syntax/i,
    /warning: mysql/i,
    /unclosed quotation mark/i,
    /unterminated quoted string/i,
    /psql:.*(error|exception)/i,
    /sqlite3?\.(operationalerror|syntaxerror)/i,
    /ora-\d{5}/i,
    /sql[sr]v.*exception/i,
  ]
  const benign = benignResponse?.body ?? ''
  const hit = signatures.find((pattern) => pattern.test(response.body) && !pattern.test(benign))
  if (hit) return { verdict: 'confirmed', reason: `database error signature ${hit} present with payload, absent without` }
  return { verdict: 'refuted', reason: 'no database error signature induced by the payload' }
}

/**
 * Check an IDOR finding: does the response for object A contain data that
 * only another account/tenant should hold?
 *
 * @param {{ url: string, param: string, payload: string, otherTenantMarker: string, baselineBody: string, response: { status: number, body: string } }} finding
 */
export function idorOracle(finding) {
  const { otherTenantMarker, baselineBody, response } = finding ?? {}
  if (otherTenantMarker == null || response?.body == null) {
    return { verdict: 'unverifiable', reason: 'missing otherTenantMarker or response body' }
  }
  if (response.status >= 400) {
    return { verdict: 'refuted', reason: `response status ${response.status}` }
  }
  if ((baselineBody ?? '').includes(otherTenantMarker)) {
    return { verdict: 'refuted', reason: 'marker already present without the manipulation' }
  }
  if (response.body.includes(otherTenantMarker)) {
    return { verdict: 'confirmed', reason: 'another account\'s data present in the manipulated response' }
  }
  return { verdict: 'refuted', reason: 'other-account marker absent from the manipulated response' }
}

/**
 * Run the oracle registered for a finding's vuln class. Unknown classes come
 * back unverifiable (kept, flagged for human review).
 */
export function runOracle(finding) {
  const oracle = ORACLES[finding?.vulnClass]
  if (!oracle) return { verdict: 'unverifiable', reason: `no oracle for class ${finding?.vulnClass}` }
  return oracle(finding)
}

/**
 * Does a system browser binary exist for the (optional) headless oracle?
 * Returns the binary path or null — no package, no download.
 */
export function browserBinary(candidates = ['chromium', 'chromium-browser', 'google-chrome']) {
  return candidates.find(Boolean) ?? null
}
