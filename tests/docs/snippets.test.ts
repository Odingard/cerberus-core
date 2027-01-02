/**
 * Extract and execute every TypeScript snippet in README.md and
 * docs/MIGRATION-POLICY.md. Intentionally non-runnable blocks must be
 * marked with a `skip` fence or a `cerberus-doc-skip` comment.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

interface Snippet {
  readonly file: string;
  readonly index: number;
  readonly info: string;
  readonly code: string;
  readonly skipped: boolean;
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const FILES = ['README.md', 'docs/MIGRATION-POLICY.md'] as const;

function extractSnippets(file: string): Snippet[] {
  const markdown = readFileSync(join(ROOT, file), 'utf8');
  const snippets: Snippet[] = [];
  const fence = /```([^\n`]*)\n([\s\S]*?)```/g;
  let match: RegExpExecArray | null = fence.exec(markdown);
  let index = 0;
  while (match !== null) {
    const info = (match[1] ?? '').trim();
    const lang = info.split(/\s+/)[0] ?? '';
    if (lang === 'typescript' || lang === 'ts') {
      const code = match[2] ?? '';
      const skipped =
        /\bskip\b/.test(info) ||
        /^\s*\/\/\s*cerberus-doc-skip\b/m.test(code) ||
        /^\s*\/\*\s*cerberus-doc-skip\b/m.test(code);
      snippets.push({ file, index, info, code, skipped });
      index += 1;
    }
    match = fence.exec(markdown);
  }
  return snippets;
}

function runSnippet(snippet: Snippet): { status: number | null; output: string } {
  const dir = mkdtempSync(join(tmpdir(), 'cerberus-doc-'));
  const file = join(dir, `snippet-${String(snippet.index)}.mts`);
  const rewritten = snippet.code.replaceAll(
    /from ['"]@cerberus-ai\/core['"]/g,
    `from '${join(ROOT, 'src/index.ts')}'`,
  );
  writeFileSync(file, rewritten);
  const result = spawnSync(process.execPath, ['--import', 'tsx', file], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, CERBERUS_DOC_SNIPPET: '1' },
    timeout: 20_000,
  });
  return {
    status: result.status,
    output: `${result.stdout ?? ''}${result.stderr ?? ''}${result.error ? String(result.error) : ''}`,
  };
}

describe('documentation TypeScript snippets', () => {
  for (const file of FILES) {
    const snippets = extractSnippets(file);
    it(`finds TypeScript snippets in ${file}`, () => {
      expect(snippets.length).toBeGreaterThan(0);
    });

    for (const snippet of snippets) {
      const title = `${file} typescript block ${String(snippet.index)}`;
      if (snippet.skipped) {
        it(`${title} is explicitly marked non-runnable`, () => {
          expect(snippet.skipped).toBe(true);
        });
        continue;
      }
      it(`${title} executes`, () => {
        const result = runSnippet(snippet);
        expect(result.status, result.output).toBe(0);
      });
    }
  }
});
