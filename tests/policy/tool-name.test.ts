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
    expect(normalizeToolName('gmail\u2024read')).toBe('gmail.read');
    expect(normalizeToolName('gmail\u2044read')).toBe('gmail.read');
    expect(toolNamesMatch('gmail_read', 'gmail.read')).toBe(true);
    expect(toolNamesMatch('gmail-read', 'gmail/read')).toBe(true);
    expect(toolNamesMatch('ｇｍａｉｌ．ｒｅａｄ', 'gmail.read')).toBe(true);
    expect(connectorOwnsTool('gmail', 'Gmail.read')).toBe(true);
    expect(connectorOwnsTool('google-workspace', 'google_workspace.drive.read')).toBe(true);
  });

  it('looks up presented hashes by a unique normalized key', () => {
    expect(lookupNormalizedKey({ 'gmail.read': 'pinned-hash' }, 'Gmail.read')).toBe('pinned-hash');
    expect(lookupNormalizedKey({ 'gmail.read': 'a', Gmail_read: 'b' }, 'gmail-read')).toBe(
      'ambiguous',
    );
  });
});
