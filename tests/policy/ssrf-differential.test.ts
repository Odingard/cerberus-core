/**
 * Main-vs-head SSRF differential for PR #42.
 *
 * Fetch and writeMemory inputs, including the reviewer repros. Head must
 * match main except the benign File:-style content cases in the fixture.
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { inspectSsrfTargets } from '../../src/policy/ssrf.js';
import type { ToolPolicySchema } from '../../src/policy/schema.js';

interface DifferentialCase {
  readonly id: string;
  readonly tool: 'fetch' | 'memory';
  readonly value: string;
  readonly main: 'allow' | 'deny';
  readonly allowDiff: boolean;
}

const FETCH_SCHEMA: ToolPolicySchema = {
  toolName: 'fetchUrl',
  capability: 'read-untrusted',
  arguments: [{ name: 'url', role: 'destination' }],
};

const MEMORY_SCHEMA: ToolPolicySchema = {
  toolName: 'writeMemory',
  capability: 'memory',
  arguments: [
    { name: 'key', role: 'resource' },
    { name: 'value', role: 'content' },
  ],
};

const PROTECT = { policy: { preset: 'protect' as const } };

function typescriptSlice(): string {
  const path = join(process.cwd(), 'node_modules/typescript/lib/typescript.js');
  if (existsSync(path)) {
    return readFileSync(path, 'utf8').slice(0, 1024 * 1024);
  }
  return 'bindSourceFile: () => bindSourceFile,\nFile: typescript.js\n';
}

function loadCases(): DifferentialCase[] {
  const fixture = join(dirname(fileURLToPath(import.meta.url)), 'ssrf-main-differential.json');
  return JSON.parse(readFileSync(fixture, 'utf8')) as DifferentialCase[];
}

function decide(entry: DifferentialCase): 'allow' | 'deny' {
  const value = entry.value === '__TYPESCRIPT_SLICE__' ? typescriptSlice() : entry.value;
  const blocked =
    entry.tool === 'fetch'
      ? inspectSsrfTargets({
          args: { url: value },
          schema: FETCH_SCHEMA,
          capability: 'read-untrusted',
          toolName: 'fetchUrl',
          config: PROTECT,
        }).blocked
      : inspectSsrfTargets({
          args: { key: 'k', value },
          schema: MEMORY_SCHEMA,
          capability: 'memory',
          toolName: 'writeMemory',
          config: PROTECT,
        }).blocked;
  return blocked ? 'deny' : 'allow';
}

describe('SSRF differential against main', () => {
  it('matches main except benign File: content cases', () => {
    const cases = loadCases();
    expect(cases.length).toBeGreaterThanOrEqual(456);
    expect(
      cases.some((entry) => entry.tool === 'fetch' && entry.value === 'file: /etc/passwd'),
    ).toBe(true);
    expect(
      cases.some((entry) => entry.tool === 'memory' && entry.value === 'javascript: alert(1)'),
    ).toBe(true);
    const unexpected: string[] = [];
    for (const entry of cases) {
      const head = decide(entry);
      if (head === entry.main) {
        continue;
      }
      if (entry.allowDiff && entry.main === 'deny' && head === 'allow') {
        continue;
      }
      unexpected.push(
        `${entry.id} ${entry.tool} ${JSON.stringify(entry.value).slice(0, 80)} main=${entry.main} head=${head}`,
      );
    }
    expect(unexpected).toEqual([]);
  });

  it('keeps destination javascript and vbscript prose on main allow decisions', () => {
    const values = [
      'see javascript:alert(1)',
      'see javascript: alert(1)',
      'see vbscript:alert(1)',
      'see vbscript: alert(1)',
      `${'x'.repeat(5000)} javascript:alert(1) tail`,
    ];
    for (const value of values) {
      expect(
        inspectSsrfTargets({
          args: { url: value },
          schema: FETCH_SCHEMA,
          capability: 'read-untrusted',
          toolName: 'fetchUrl',
          config: PROTECT,
        }).blocked,
        value.slice(0, 40),
      ).toBe(false);
    }
  });
});
