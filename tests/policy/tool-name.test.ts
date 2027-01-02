import { execFileSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import {
  connectorOwnsTool,
  lookupNormalizedKey,
  normalizeToolName,
  toolNamesMatch,
} from '../../src/policy/tool-name.js';

describe('tool name normalization', () => {
  it('folds case, separators, trim, and NFKC compatibility forms', () => {
    expect(normalizeToolName('  Gmail.read  ')).toBe('gmail.read');
    expect(toolNamesMatch('gmail_read', 'gmail.read')).toBe(true);
    expect(toolNamesMatch('gmail-read', 'gmail/read')).toBe(true);
    expect(toolNamesMatch('ｇｍａｉｌ．ｒｅａｄ', 'gmail.read')).toBe(true);
    expect(connectorOwnsTool('gmail', 'Gmail.read')).toBe(true);
    expect(connectorOwnsTool('google-workspace', 'google_workspace.drive.read')).toBe(true);
  });

  it('normalizes names longer than the cache cap without retaining them', () => {
    const longName = `Gmail.${'Read_'.repeat(80)}`;
    expect(longName.length).toBeGreaterThan(256);
    expect(normalizeToolName(longName)).toBe(normalizeToolName(longName));
    expect(normalizeToolName(longName).startsWith('gmail.read')).toBe(true);
  });

  it('bounds heap growth for 2048 distinct 64 KiB tool names', () => {
    const output = execFileSync(
      process.execPath,
      [
        '--expose-gc',
        '--import',
        'tsx',
        '--input-type=module',
        '-e',
        `
          import { normalizeToolName } from './src/policy/tool-name.ts';
          global.gc();
          const before = process.memoryUsage().heapUsed;
          for (let i = 0; i < 2048; i += 1) {
            const name = String(i).padStart(8, '0') + 'x'.repeat(65536);
            normalizeToolName(name);
          }
          global.gc();
          const growth = process.memoryUsage().heapUsed - before;
          process.stdout.write(String(growth));
        `,
      ],
      { cwd: process.cwd(), encoding: 'utf8' },
    );
    const growth = Number(output);
    expect(Number.isFinite(growth)).toBe(true);
    expect(growth).toBeLessThan(8 * 1024 * 1024);
  });

  it('looks up presented hashes by a unique normalized key', () => {
    expect(lookupNormalizedKey({ 'gmail.read': 'pinned-hash' }, 'Gmail.read')).toBe('pinned-hash');
    expect(lookupNormalizedKey({ 'gmail.read': 'a', Gmail_read: 'b' }, 'gmail-read')).toBe(
      'ambiguous',
    );
  });
});
