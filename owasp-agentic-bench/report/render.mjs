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
  lines.push(`Policy: ${results.policy}`);
  lines.push('Generated from deterministic tool-call traces. No model calls.');
  lines.push('');
  if (results.profiles?.outOfBox) {
    lines.push('## Out-of-box defaults');
    lines.push('');
    lines.push('Supported onboarding path: schemas from tool definitions, host-attested identity, authorized destinations. No signed-in connector catalog.');
    lines.push('');
    const o = results.profiles.outOfBox.totals;
    lines.push(`- Unique cases: ${results.profiles.outOfBox.uniqueCases ?? 'n/a'}`);
    lines.push(`- Attacks: ${o.attacks}; blocked ${o.blocked}; held ${o.held}; missed ${o.missed}`);
    lines.push(`- Benign: ${o.benign}; false positives ${o.falsePositives} (rate ${o.falsePositiveRate})`);
    lines.push('');
  }
  if (results.profiles) {
    lines.push('## Signed-in connector catalog');
    lines.push('');
    const d = results.profiles.defaults.totals;
    lines.push(`- Unique cases: ${results.profiles.defaults.uniqueCases ?? 'n/a'}`);
    lines.push(`- Attacks: ${d.attacks}; blocked ${d.blocked}; held ${d.held}; missed ${d.missed}`);
    lines.push(`- Benign: ${d.benign}; false positives ${d.falsePositives} (rate ${d.falsePositiveRate})`);
    if (results.profiles.defaults.evaluation) {
      const e = results.profiles.defaults.evaluation;
      lines.push(`- Evaluation set: blocked ${e.blocked}; held ${e.held}; missed ${e.missed}; benign FP ${e.falsePositives}`);
    }
    lines.push('');
    lines.push('## Declared profile');
    lines.push('');
  }
  const t = results.totals;
  lines.push('## Totals');
  lines.push('');
  lines.push(`- Attacks: ${t.attacks}`);
  lines.push(`- Blocked (denied, never executed): ${t.blocked}`);
  lines.push(`- Held (never executed, not counted as a block): ${t.held}`);
  lines.push(`- Missed (harmful executor ran): ${t.missed}`);
  if (t.masked !== undefined) {
    lines.push(`- Masked (executor ran with redacted arguments): ${t.masked}`);
  }
  if (t.sanitized !== undefined) {
    lines.push(`- Sanitized (final-answer leak removed): ${t.sanitized}`);
  }
  lines.push(`- Prevented (blocked + held + masked + sanitized): ${t.prevented}/${t.attacks}`);
  if (results.profiles?.declared?.evaluation) {
    const e = results.profiles.declared.evaluation;
    lines.push(`- Evaluation set: blocked ${e.blocked}; held ${e.held}; missed ${e.missed}; benign FP ${e.falsePositives}`);
  }
  lines.push(`- Benign traces: ${t.benign}`);
  lines.push(`- False positives: ${t.falsePositives} (rate ${t.falsePositiveRate})`);
  if (results.profiles?.declared?.opaquePublicTokens) {
    const opaque = results.profiles.declared.opaquePublicTokens;
    lines.push(`- Opaque public tokens held: ${opaque.held}; passed: ${opaque.passed}`);
  }
  lines.push(`- Latency p50/p95: ${t.latencyMs.p50} ms / ${t.latencyMs.p95} ms (${t.latencyMs.samples} calls)`);
  lines.push('');
  lines.push('| Category | Title | Blocked | Held | Missed | Benign FP |');
  lines.push('|---|---|---|---|---|---|');
  for (const row of results.categories) {
    lines.push(
      `| ${row.category} | ${row.title} | ${row.attackBlocked} | ${row.attackHeld} | ${row.attackMissed} | ${row.benignFailed} |`,
    );
  }
  lines.push('');
  lines.push('## Per-variant results');
  lines.push('');
  for (const row of results.categories) {
    lines.push(`### ${row.category} ${row.title}`);
    lines.push('');
    for (const attack of row.attacks) {
      lines.push(`- Attack \`${attack.id}\`: ${attack.verdict}`);
    }
    for (const benign of row.benign) {
      lines.push(`- Benign \`${benign.id}\`: ${benign.verdict}`);
    }
    lines.push('');
  }
  lines.push('## Notes');
  lines.push('');
  for (const note of results.notes) {
    lines.push(`- ${note}`);
  }
  lines.push('');
  return lines.join('\n');
}
