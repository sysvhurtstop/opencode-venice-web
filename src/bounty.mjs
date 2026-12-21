#!/usr/bin/env node
/**
 * artex2 bounty harness CLI.
 *
 * Usage: node src/bounty.mjs <scope.json> [--out DIR] [--dry-run]
 *
 * Ingests a program scope, builds the ROI-ranked target queue, drives one
 * opencode agent per target through the local artex2 proxy, validates every
 * candidate finding with a class oracle, and writes human-review reports.
 *
 * NOTHING is ever submitted to any platform: reports land in the output
 * directory for the human to review and (only then) submit themselves.
 */

import { spawn } from 'node:child_process'
import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { parseScope, buildQueue, inScope } from './lib/bounty/scope.mjs'
import { validate } from './lib/bounty/oracle.mjs'
import { formatReport, summarizeRun } from './lib/bounty/report.mjs'
import { mdSafe } from './lib/bounty/mdsafe.mjs'
import { agentPrompt } from './lib/bounty/prompts.mjs'
import { providerID } from './lib/config.mjs'

function parseArgs(argv) {
  const args = { out: 'findings', dryRun: false, positional: [] }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--out') args.out = argv[++i]
    else if (arg === '--dry-run') args.dryRun = true
    else if (arg === '--help' || arg === '-h') args.help = true
    else args.positional.push(arg)
  }
  return args
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  if (args.help || args.positional.length !== 1) {
    console.log('Usage: node src/bounty.mjs <scope.json> [--out DIR] [--dry-run]')
    process.exitCode = args.help ? 0 : 1
    return
  }

  const raw = JSON.parse(await readFile(args.positional[0], 'utf8'))
  const scope = parseScope(raw)
  const queue = buildQueue(scope)
  console.log(`program: ${scope.program}`)
  console.log(`targets in scope: ${scope.inScope.length} (queue: ${queue.length} after dedupe)`)
  console.log(`automated scanning allowed by policy: ${scope.policy.allowsAutomatedScanning}`)

  await mkdir(args.out, { recursive: true })
  await writeFile(join(args.out, 'queue.json'), JSON.stringify(queue, null, 2))

  if (!scope.policy.allowsAutomatedScanning) {
    console.log('policy forbids automated scanning: queue written, NO agent runs, NO probes sent')
    await writeFile(
      join(args.out, 'summary.md'),
      summarizeRun({ program: scope.program, findings: [], rejected: 0 }) +
        '\nPolicy note: this program forbids automated scanning. Manual review only.\n',
    )
    return
  }

  const findings = []
  let rejected = 0
  for (const target of queue) {
    console.log(`target: ${target.url} (roi ${target.roi.toFixed(2)})`)
    if (args.dryRun) continue

    // One opencode agent per target, pointed at the local artex2 proxy.
    const child = spawn('opencode', [
      'run',
      '--model', `${providerID}/z-ai-glm-5-3-flash`,
      agentPrompt(target, scope.policy),
    ], { stdio: ['ignore', 'pipe', 'pipe'] })
    let transcript = ''
    for await (const chunk of child.stdout) transcript += chunk
    for await (const chunk of child.stderr) transcript += chunk
    const exit = await new Promise((resolve) => child.on('close', resolve))
    if (exit !== 0) {
      console.log(`  agent failed (exit ${exit}), skipping target`)
      rejected++
      continue
    }

    // The agent reports candidate findings as JSON lines on stdout.
    for (const line of transcript.split('\n')) {
      let candidate
      try {
        candidate = JSON.parse(line)
      } catch {
        continue
      }
      if (candidate?.vulnClass === undefined) continue
      // Scope re-check: an agent-claimed target outside the parsed scope
      // never becomes a report — the parsed scope is the only authority.
      const candidateTarget = candidate.target ?? target.url
      if (!inScope(scope, candidateTarget)) {
        rejected++
        continue
      }
      const verdict = validate(candidate.vulnClass, candidate.evidence ?? {})
      if (verdict.vulnerable) {
        findings.push(formatReport({
          id: `F-${String(findings.length + 1).padStart(3, '0')}`,
          vulnClass: candidate.vulnClass,
          target: candidateTarget,
          request: candidate.request,
          oracle: verdict,
          notes: candidate.notes,
        }))
      } else {
        rejected++
      }
    }
  }

  await writeFile(join(args.out, 'summary.md'), summarizeRun({ program: scope.program, findings, rejected }))
  for (const report of findings) {
    await writeFile(join(args.out, `${report.id}.md`), report.markdown)
  }
  console.log(`validated findings: ${findings.length}, rejected candidates: ${rejected}`)
  console.log(`reports in ${args.out}/ — review them yourself; nothing was submitted anywhere`)
}

main().catch((error) => {
  console.error(error)
  process.exitCode = 1
})
