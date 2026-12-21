import { test } from 'node:test'
import assert from 'node:assert/strict'
import { agentPrompt } from '../src/lib/bounty/prompts.mjs'

test('agentPrompt names the target, the rate limit, and forbids submission', () => {
  const prompt = agentPrompt({ url: 'https://a.com' }, { maxRequestsPerSecond: 2 })
  assert.match(prompt, /https:\/\/a\.com/)
  assert.match(prompt, /2 request\(s\) per second/)
  assert.match(prompt, /do NOT submit|do not submit/i)
  assert.match(prompt, /"vulnClass"/)
})
