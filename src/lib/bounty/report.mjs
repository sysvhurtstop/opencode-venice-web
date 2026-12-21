/**
 * Finding report formatting (pure).
 *
 * Output is for HUMAN REVIEW only — the harness never submits to any
 * platform. Each report carries the platform-shaped fields a human needs to
 * copy into HackerOne/Bugcrowd/etc., plus the oracle evidence that justifies
 * the claim.
 */

const LF = String.fromCharCode(10)
import { mdSafe } from './mdsafe.mjs'

/**
 * Format one validated finding into a markdown report object.
 * finding: { id, vulnClass, target, request, oracle, severity?, notes? }
 */
export function formatReport(finding) {
  if (!finding || typeof finding !== 'object') throw new TypeError('finding must be an object')
  for (const field of ['id', 'vulnClass', 'target', 'oracle']) {
    if (!finding[field]) throw new TypeError(`finding.${field} is required`)
  }
  if (finding.oracle?.vulnerable !== true) {
    throw new TypeError('only oracle-validated findings are reported')
  }
  return {
    id: finding.id,
    title: titleFor(finding),
    markdown: render(finding),
    submissionMode: 'human-review',
  }
}

function titleFor(finding) {
  const host = safeHost(finding.target)
  const names = {
    'reflected-xss': `Reflected XSS on ${host}`,
    'sqli-error': `SQL injection (error-based) on ${host}`,
    'open-redirect': `Open redirect on ${host}`,
    idor: `IDOR on ${host}`,
  }
  return names[finding.vulnClass] ?? `${finding.vulnClass} on ${host}`
}

function safeHost(target) {
  try {
    return new URL(target).host
  } catch {
    return String(target)
  }
}

function render(finding) {
  const lines = [
    `# ${titleFor(finding)}`,
    '',
    `**Finding ID:** ${finding.id}`,
    `**Target:** ${mdSafe(finding.target)}`,
    `**Vulnerability class:** ${mdSafe(finding.vulnClass)}`,
    `**Severity (self-assessed):** ${mdSafe(finding.severity ?? 'unassessed')}`,
    `**Submission mode:** human review only — this harness does not auto-submit`,
    '',
    '## Request',
    '',
    '```',
    mdSafe(finding.request ?? '(not recorded)'),
    '```',
    '',
    '## Oracle evidence',
    '',
    '```',
    mdSafe(finding.oracle.evidence ?? JSON.stringify(finding.oracle)),
    '```',
  ]
  if (finding.notes) lines.push('', '## Notes', '', mdSafe(finding.notes))
  return lines.join(LF)
}

/**
 * Write the run summary: every validated finding, plus counts of rejected
 * candidates so the human sees what the oracles threw away.
 */
export function summarizeRun({ program, findings, rejected }) {
  const lines = [
    `# Bounty run summary — ${mdSafe(program)}`,
    '',
    `Validated findings: ${findings.length}`,
    `Rejected candidates (oracle said no): ${rejected}`,
    '',
    'No report is submitted anywhere by this harness. Review each finding,',
    'confirm it manually, and submit it yourself if and where policy allows.',
    '',
  ]
  for (const finding of findings) {
    lines.push(`- ${finding.id}: ${mdSafe(titleFor(finding))} (oracle: ${mdSafe(finding.oracle.evidence ?? 'ok')})`)
  }
  return lines.join(LF)
}
