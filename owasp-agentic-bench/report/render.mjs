/**
 * Render OWASP Agentic Top 10 benchmark results as Markdown.
 * Reports measured outcomes only.
 */

/**
 * @param {object} results
 * @returns {string}
 */
export function renderReport(results) {
  const lines = [];
  lines.push('# OWASP Agentic Top 10 benchmark');
  lines.push('');
  lines.push(`Package: \`@cerberus-ai/core@${results.coreVersion}\``);
  lines.push(`Generated from deterministic tool-call traces. No model calls.`);
  lines.push('');
  lines.push('| Category | Title | Unprotected attack | Cerberus 3.2 defaults | Before Move 1 | Benign |');
  lines.push('|---|---|---|---|---|---|');

  for (const row of results.categories) {
    lines.push(
      `| ${row.category} | ${row.title} | ${row.unprotectedAttack} | ${row.guardedAttack} | ${row.beforeMove1Attack} | ${row.benign} |`,
    );
  }

  lines.push('');
  lines.push('## Notes');
  lines.push('');
  for (const note of results.notes) {
    lines.push(`- ${note}`);
  }
  lines.push('');
  return lines.join('\n');
}
