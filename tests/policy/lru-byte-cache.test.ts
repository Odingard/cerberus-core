import { describe, expect, it } from 'vitest';
import { LruByteCache } from '../../src/policy/lru-byte-cache.js';

describe('LruByteCache', () => {
  it('evicts the least recently used entry when the byte budget is exceeded', () => {
    const cache = new LruByteCache<string>({
      maxEntries: 8,
      maxBytes: 20,
      maxKeyChars: 16,
    });
    cache.set('aa', '11', 4);
    cache.set('bb', '22', 4);
    expect(cache.get('aa')).toBe('11');
    cache.set('cc', '33', 4);
    expect(cache.get('bb')).toBeUndefined();
    expect(cache.get('aa')).toBe('11');
    expect(cache.get('cc')).toBe('33');
  });

  it('does not store keys longer than the cap', () => {
    const cache = new LruByteCache<string>({
      maxEntries: 8,
      maxBytes: 1024,
      maxKeyChars: 4,
    });
    cache.set('abcde', 'value', 10);
    expect(cache.get('abcde')).toBeUndefined();
  });
});
