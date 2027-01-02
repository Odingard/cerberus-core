/**
 * Extract and execute every TypeScript fence in README.md and
 * docs/MIGRATION-POLICY.md. Snippets marked `skip` are ignored.
 * When a runnable snippet is followed by a text fence, stdout must
 * contain that text.
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FILES = ['README.md', 'docs/MIGRATION-POLICY.md'] as const;

interface Fence {
  readonly lang: string;
  readonly info: string;
  readonly body: string;
  readonly index: number;
}

function parseFences(markdown: string): Fence[] {
  const fences: Fence[] = [];
  const re = /^```([^\n]*)\n([\s\S]*?)^```/gm;
  let match: RegExpExecArray | null = re.exec(markdown);
  let index = 0;
  while (match !== null) {
    const info = (match[1] ?? '').trim();
    const lang = info.split(/\s+/)[0]?.toLowerCase() ?? '';
    fences.push({ lang, info, body: match[2] ?? '', index });
    index += 1;
    match = re.exec(markdown);
  }
  return fences;
}

function isTypeScript(fence: Fence): boolean {
  return fence.lang === 'typescript' || fence.lang === 'ts';
}

function isSkipped(fence: Fence): boolean {
  return /\b(skip|no-run|norun)\b/i.test(fence.info);
}

function isExpectedOutput(fence: Fence): boolean {
  return fence.lang === '' || fence.lang === 'text' || fence.lang === 'console';
}

function runSnippet(file: string, fence: Fence): { stdout: string; stderr: string } {
  const dir = mkdtempSync(join(ROOT, '.doc-snippet-'));
  const snippetPath = join(dir, 'snippet.ts');
  writeFileSync(snippetPath, fence.body);
  const result = spawnSync('npx', ['tsx', snippetPath], {
    cwd: ROOT,
    encoding: 'utf8',
    env: {
      ...process.env,
      CERBERUS_APPROVAL_KEY: process.env['CERBERUS_APPROVAL_KEY'] ?? 'doc-snippet-approval-key',
    },
    timeout: 30_000,
  });
  rmSync(dir, { recursive: true, force: true });
  if (result.status !== 0) {
    throw new Error(
      `${file} fence #${String(fence.index)} failed:\n${result.stderr || result.stdout || result.error?.message || 'unknown error'}`,
    );
  }
  return { stdout: result.stdout, stderr: result.stderr };
}

function main(): void {
  let ran = 0;
  for (const file of FILES) {
    const markdown = readFileSync(join(ROOT, file), 'utf8');
    const fences = parseFences(markdown);
    for (let i = 0; i < fences.length; i += 1) {
      const fence = fences[i];
      if (fence === undefined || !isTypeScript(fence) || isSkipped(fence)) {
        continue;
      }
      const output = runSnippet(file, fence);
      ran += 1;
      const next = fences[i + 1];
      if (next !== undefined && isExpectedOutput(next)) {
        const expected = next.body.trim();
        if (expected.length > 0 && !output.stdout.includes(expected)) {
          throw new Error(
            `${file} fence #${String(fence.index)} stdout did not include documented output:\n${expected}\n--- stdout ---\n${output.stdout}`,
          );
        }
      }
      process.stdout.write(`ok  ${file} fence #${String(fence.index)}\n`);
    }
  }
  if (ran === 0) {
    throw new Error('No TypeScript documentation snippets were executed.');
  }
  process.stdout.write(`Executed ${String(ran)} TypeScript documentation snippets.\n`);
}

main();
