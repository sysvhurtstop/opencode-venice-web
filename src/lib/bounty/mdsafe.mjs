/**
 * Escape untrusted (agent- or scope-supplied) text before it is rendered into
 * markdown review reports. Reviewers act on these files, so content spoofing
 * is a real threat: fenced code blocks must not be closable from inside, and
 * lines must not start with markdown structure characters.
 */
export function mdSafe(text) {
  return String(text ?? '')
    .replaceAll('`', '\u200b`') // zero-width space before every backtick: no fence can ever close
    .replaceAll('\r\n', '\n')
    .split('\n')
    .map((line) => (line.length === 0 ? '' : line.replace(/^(#+\s|[-*+]\s|>\s?|\d+[.)]\s|={2,}|-{2,})/, '\\$&')))
    .join('\n')
}
