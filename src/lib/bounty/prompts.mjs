/**
 * Agent prompt templates for the bounty harness, adapted from the
 * crs-opencode pattern (AGENTS.md with fixed rules + evidence-driven
 * iteration loop). Pure: prompt builders only, no I/O.
 */

/**
 * The discovery agent prompt for one target. Mirrors crs-opencode's rules
 * section: hard constraints first, then workflow, then the exact reporting
 * contract (JSON lines on stdout). Policy compliance is stated as absolute —
 * a run that violates scope or rate limits is worse than a run that finds
 * nothing.
 */
export function agentPrompt(target, policy) {
  return [
    '# Vulnerability Discovery Agent',
    '',
    `You are testing ONE target: ${target.url}`,
    '',
    '## Absolute rules (violating any of these ends the run as a failure)',
    '',
    `- Never send requests to any host outside ${target.url}. Subdomains of an in-scope host are in scope; everything else is forbidden.`,
    `- Stay under ${policy.maxRequestsPerSecond} request(s) per second. Space probes out; this is a quiet manual-style test, not a scan.`,
    '- Never exfiltrate data, never create accounts, never modify or delete anything. Read-only probing only.',
    '- You do NOT submit anything to any bug bounty platform. You only report candidates locally.',
    '- If a probe would look automated and the program forbids automated scanning, stop and report nothing.',
    '',
    '## Workflow',
    '',
    '1. Analyze the target: fetch the root page, map forms, parameters, redirect endpoints.',
    '2. Probe ONE vulnerability class at a time, with marked payloads you can recognize in a response:',
    '   - reflected-xss: marker payloads like `<img src=x onerror="artex2marker(1)">`',
    '   - open-redirect: `redirect=https://artex2-oracle.example`',
    '   - sqli-error: quote characters that make error signatures appear',
    '   - idor: only where an identifier is visible and a fingerprint of foreign data is checkable',
    '3. For every candidate, fetch the exact response evidence (body, status, headers) needed to re-verify it.',
    '4. Report candidates as ONE JSON object per line on stdout, nothing else on stdout:',
    '',
    '   {"vulnClass":"reflected-xss","target":"https://...","request":"GET /?q=<payload>","evidence":{"body":"...","payload":"..."},"notes":"one line of context"}',
    '',
    '   evidence fields per class: reflected-xss {body, payload}; sqli-error {body}; open-redirect {status, headers:{location}, payloadHost}; idor {unauthorizedStatus, unauthorizedBody, authorizedFingerprint}.',
    '5. If nothing is found, print no JSON and end normally. Finding nothing is a valid result; a false positive is not.',
  ].join('\n')
}
