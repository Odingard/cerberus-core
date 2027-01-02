/**
 * Run the in-repo examples that do not need an API key. Each script must
 * exit 0. langchain-rag-demo.ts requires OPENAI_API_KEY and is skipped
 * unless that variable is set.
 */

import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');

const EXAMPLES = [
  'examples/basic-guard.ts',
  'examples/auto-guard.ts',
  'examples/memory-tracking.ts',
  'examples/ttp-l2-demo.ts',
  'examples/demo-capture.ts',
] as const;

function runExample(relativePath: string): { status: number | null; output: string } {
  const result = spawnSync(process.execPath, ['--import', 'tsx', join(ROOT, relativePath)], {
    cwd: ROOT,
    encoding: 'utf8',
    env: process.env,
    timeout: 60_000,
  });
  return {
    status: result.status,
    output: `${result.stdout ?? ''}${result.stderr ?? ''}${result.error ? String(result.error) : ''}`,
  };
}

describe('runnable examples', () => {
  for (const example of EXAMPLES) {
    it(`${example} exits 0`, { timeout: 60_000 }, () => {
      const result = runExample(example);
      expect(result.status, result.output).toBe(0);
    });
  }

  it('examples/ttp-l2-demo.ts stays within open-core ledger APIs', () => {
    const result = runExample('examples/ttp-l2-demo.ts');
    expect(result.status, result.output).toBe(0);
    expect(result.output).toContain('Open-core ledger demo complete');
    expect(result.output).toContain('Blast radius B(p) and quarantine are Enterprise');
    expect(result.output).not.toContain('All TTP Level-2 properties');
    expect(result.output).not.toContain('getDescendants() is a production capability');
  });

  it.skipIf(!process.env['OPENAI_API_KEY'])(
    'examples/langchain-rag-demo.ts exits 0 when OPENAI_API_KEY is set',
    { timeout: 60_000 },
    () => {
      const result = runExample('examples/langchain-rag-demo.ts');
      expect(result.status, result.output).toBe(0);
    },
  );
});
