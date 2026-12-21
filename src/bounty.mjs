#!/usr/bin/env node
/**
 * artex2 bounty harness - single-researcher bug-bounty runner.
 *
 *   node src/bounty.mjs --scope program.json [--out findings] [--model z-ai-glm-5-3-flash]
 *   node src/bounty.mjs --init-scope program.json   # write a scope template
 *
 * The runner: loads the program scope, builds the ROI-ordered target queue,
 * renders the agent prompt (src/lib/bounty/prompts/agent.md), and launches one
 * `opencode run` per target against the local artex2 proxy. Findings JSON is
 * validated, re-checked through the oracles where possible, and rendered to
 * markdown reports for HUMAN review. Nothing is ever submitted automatically.
 *
 * Zero runtime dependencies: node:std only, plus the system `opencode` and
 * `curl` binaries when they are installed (degrade gracefully without them).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { parseScope, buildQueue, inScope } from './lib/bounty/scope.mjs'
import { runOracle } from './lib/bounty/oracle.mjs'
import { formatReport, formatSummary } from './lib/bounty/report.mjs'
import { log, warn } from './lib/log.mjs'

const args = process.argv.slice(2)
const flag = (name, fallback) => {
  const index = args.indexOf(`--${name}`)
  return index >= 0 ? args[index + 1] : fallback
}

const scopePath = flag('scope')
const outDir = path.resolve(flag('out', 'findings'))
const model = flag('model', 'z-ai-glm-5-3-flash')
const budgetUsd = Number(flag('budget', 20))
const timeoutMinutes = Number(flag('timeout', 30))
const dryRun = args.includes('--dry-run')

if (args.includes('--init-scope')) {
  const target = flag('init-scope')
  const template = {
    program: 'example-program',
    in_scope: [{ url: 'https://target.example', type: 'web', payout: 500 }],
    out_of_scope: ['https://blog.target.example'],
    policy: { max_requests_per_second: 1, allows_automated_scanning: true, human_submission_only: true },
  }
  writeFileSync(target, JSON.stringify(template, null, 2) + '\n')
  log(`scope template written to ${target} - edit it before any run`)
  process.exit(0)
}

if (!scopePath) {
  warn('usage: node src/bounty.mjs --scope <scope.json> [--out findings] [--model <id>] [--budget <usd>] [--timeout <minutes>]')
  warn('       node src/bounty.mjs --init-scope <scope.json>   # write a template first')
  process.exit(1)
}

const scope = parseScope(JSON.parse(readFileSync(scopePath, 'utf8')))
const queue = buildQueue(scope)
log(`program "${scope.program}": ${queue.length} target(s) in the ROI-ordered queue`)
if (scope.policy.humanSubmissionOnly) {
  log('policy: reports go to the findings directory for human review - no auto-submission, ever')
}

mkdirSync(outDir, { recursive: true })
const template = readFileSync(new URL('./lib/bounty/prompts/agent.md', import.meta.url), 'utf8')
const summaryEntries = []

for (const target of queue) {
  if (dryRun) {
    log(`queue: ${target.url} (roi=${target.roi.toFixed(2)}, payout=${target.payout})`)
    continue
  }
  if (!inScope(scope, target.url)) continue // defensive: queue entries are pre-filtered
  const slug = new URL(target.url).host.replace(/[^a-z0-9.-]+/gi, '-')
  const findingsFile = path.join(outDir, `findings-${slug}.json`)
  const prompt = template
    .replaceAll('{program}', scope.program)
    .replaceAll('{in_scope}', scope.inScope.map((entry) => entry.url).join(', '))
    .replaceAll('{out_of_scope}', scope.outOfScope.map((entry) => entry.url).join(', ') || '(none)')
    .replaceAll('{max_requests_per_second}', String(scope.policy.maxRequestsPerSecond))
    .replaceAll('{allowed}', scope.policy.allowsAutomatedScanning ? 'allowed (still throttle)' : 'NOT allowed - manual-style probing only')
    .replaceAll('{budget_usd}', String(budgetUsd))
    .replaceAll('{timeout_minutes}', String(timeoutMinutes))
    .replaceAll('{findings_dir}', outDir)
    .replaceAll('{target_slug}', slug)

  const opencode = spawnSync('opencode', [
    'run', '--dangerously-skip-permissions', '--model', model, '--dir', process.cwd(), prompt,
  ], { encoding: 'utf8', timeout: timeoutMinutes * 60_000 })
  if (opencode.error) {
    warn(`opencode not runnable (${opencode.error.code ?? opencode.error.message}) - target ${target.url} skipped`)
    continue
  }
  writeFileSync(path.join(outDir, `run-${slug}.log`), opencode.stdout ?? '')

  let findings = null
  if (existsSync(findingsFile)) {
    try {
      findings = JSON.parse(readFileSync(findingsFile, 'utf8'))
    } catch (error) {
      warn(`findings-${slug}.json is not valid JSON (${error.message}) - kept raw for human review`)
    }
  } else {
    warn(`agent wrote no findings file for ${target.url} - see run-${slug}.log`)
  }

  for (const finding of findings?.findings ?? []) {
    const verdict = finding.oracle ?? runOracle(finding)
    const report = formatReport(finding, { scope, verdict })
    const reportPath = path.join(outDir, `report-${slug}-${(finding.title ?? 'finding').replace(/[^a-z0-9]+/gi, '-').toLowerCase().slice(0, 48)}.md`)
    writeFileSync(reportPath, report + '\n')
    summaryEntries.push({ title: finding.title, vulnClass: finding.vulnClass, url: finding.url, verdict: verdict.verdict })
    log(`finding: ${finding.title} (${verdict.verdict}) -> ${reportPath}`)
  }
}

writeFileSync(path.join(outDir, 'summary.md'), formatSummary(summaryEntries) + '\n')
log(`done: ${summaryEntries.length} finding(s) in ${outDir}/summary.md - review by hand before any submission`)
