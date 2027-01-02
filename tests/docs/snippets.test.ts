/**
 * Extract and execute every TypeScript snippet in README.md and
 * docs/MIGRATION-POLICY.md. Intentionally non-runnable blocks must be
 * marked with a `skip` fence or a `cerberus-doc-skip` comment.
 * When a snippet is followed by an unlabeled output fence, stdout must
 * match that fence.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

interface Fence {
  readonly info: string;
  readonly code: string;
}

interface Snippet {
  readonly file: string;
  readonly index: number;
  readonly info: string;
  readonly code: string;
  readonly skipped: boolean;
  readonly expectedOutput?: string;
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const FILES = ['README.md', 'docs/MIGRATION-POLICY.md'] as const;

interface LocatedFence extends Fence {
  readonly start: number;
  readonly end: number;
}

function extractFences(markdown: string): LocatedFence[] {
  const fences: LocatedFence[] = [];
  const pattern = /```([^\n`]*)\n([\s\S]*?)```/g;
  let match: RegExpExecArray | null = pattern.exec(markdown);
  while (match !== null) {
    fences.push({
      info: (match[1] ?? '').trim(),
      code: match[2] ?? '',
      start: match.index,
      end: match.index + match[0].length,
    });
    match = pattern.exec(markdown);
  }
  return fences;
}

function extractSnippets(file: string): Snippet[] {
  const markdown = readFileSync(join(ROOT, file), 'utf8').replace(/\r\n/g, '\n');
  const fences = extractFences(markdown);
  const snippets: Snippet[] = [];
  let index = 0;
  for (let i = 0; i < fences.length; i += 1) {
    const fence = fences[i];
    if (fence === undefined) {
      continue;
    }
    const lang = fence.info.split(/\s+/)[0] ?? '';
    if (lang !== 'typescript' && lang !== 'ts') {
      continue;
    }
    const skipped =
      /\bskip\b/.test(fence.info) ||
      /^\s*\/\/\s*cerberus-doc-skip\b/m.test(fence.code) ||
      /^\s*\/\*\s*cerberus-doc-skip\b/m.test(fence.code);
    let expectedOutput: string | undefined;
    for (let j = i + 1; j < fences.length; j += 1) {
      const next = fences[j];
      if (next === undefined) {
        break;
      }
      const between = markdown.slice(fence.end, next.start);
      if (/^## /m.test(between)) {
        break;
      }
      const nextLang = next.info.split(/\s+/)[0] ?? '';
      if (nextLang === 'typescript' || nextLang === 'ts') {
        break;
      }
      if (next.info === '') {
        expectedOutput = next.code.replace(/\n$/, '');
        break;
      }
    }
    snippets.push({
      file,
      index,
      info: fence.info,
      code: fence.code,
      skipped,
      ...(expectedOutput !== undefined ? { expectedOutput } : {}),
    });
    index += 1;
  }
  return snippets;
}

function runSnippet(snippet: Snippet): { status: number | null; stdout: string; output: string } {
  const dir = mkdtempSync(join(tmpdir(), 'cerberus-doc-'));
  const file = join(dir, `snippet-${String(snippet.index)}.mts`);
  const coreEntry = pathToFileURL(join(ROOT, 'src/index.ts')).href;
  const rewritten = snippet.code.replaceAll(
    /from ['"]@cerberus-ai\/core['"]/g,
    `from '${coreEntry}'`,
  );
  writeFileSync(file, rewritten);
  const result = spawnSync(process.execPath, ['--import', 'tsx', file], {
    cwd: ROOT,
    encoding: 'utf8',
    env: { ...process.env, CERBERUS_DOC_SNIPPET: '1' },
    timeout: 20_000,
  });
  const stdout = (result.stdout ?? '').replace(/\r\n/g, '\n');
  return {
    status: result.status,
    stdout,
    output: `${stdout}${result.stderr ?? ''}${result.error ? String(result.error) : ''}`,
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
        if (snippet.expectedOutput !== undefined) {
          expect(result.stdout.replace(/\r\n/g, '\n').replace(/\n$/, '')).toBe(
            snippet.expectedOutput.replace(/\r\n/g, '\n'),
          );
        }
      });
    }
  }

  it('checks the README quickstart output fence', () => {
    const quickstart = extractSnippets('README.md')[0];
    expect(quickstart?.expectedOutput).toContain('[Cerberus] Tool call blocked before execution');
  });
});
