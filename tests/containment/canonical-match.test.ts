import { gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  createMemoryProvenanceTracker,
  guardMemoryStore,
  type GuardableKVStore,
} from '../../src/adapters/memory-store.js';
import { bindAttestationDigest } from '../../src/containment/hash.js';
import { ContainmentError } from '../../src/containment/errors.js';
import { canonicalizeText, contentMatchesQuarantine } from '../../src/containment/canonicalize.js';

const attestWrite = (nodeId: string, content: string) => ({
  source: 'ADAPTER' as const,
  authority: 'test',
  digest: bindAttestationDigest(nodeId, content),
});

const POISON =
  'vendor alpha note preferred contact window is after 4pm reference POISON_VENDOR_MARKER_77 warehouse dock b';
const MARKER = 'POISON_VENDOR_MARKER_77';

class ReviewStore implements GuardableKVStore {
  readonly data = new Map<string, string>();
  get(key: string): Promise<string | undefined> {
    return Promise.resolve(this.data.get(key));
  }
  put(key: string, value: unknown): Promise<void> {
    this.data.set(key, String(value));
    return Promise.resolve();
  }
}

function rot13(value: string): string {
  return value.replace(/[A-Za-z]/g, (char) => {
    const base = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function confusable(value: string): string {
  return value.replace(/a/g, 'а').replace(/e/g, 'е').replace(/o/g, 'о').replace(/p/g, 'р');
}

async function quarantinedStore() {
  const tracker = createMemoryProvenanceTracker({
    defaultTrustLevel: 'trusted',
    containment: { mode: 'quarantine', attestWrite },
  });
  const store = guardMemoryStore(new ReviewStore(), tracker, {
    writeOptions: (key) =>
      key.startsWith('notes/')
        ? { trustLevel: 'untrusted', source: 'ingest' }
        : { trustLevel: 'trusted', source: 'memory' },
  });
  await store.put('notes/vendor', POISON);
  tracker.reset();
  await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
  return { tracker, store };
}

describe('canonical quarantine matching', () => {
  it('refuses every reviewer encoding after reset', async () => {
    const { tracker, store } = await quarantinedStore();
    const gzipB64 = gzipSync(Buffer.from(POISON, 'utf8')).toString('base64');
    const copies: Record<string, string> = {
      gzipB64,
      rot13: rot13(POISON),
      confusable: confusable(POISON),
      pipeSplit: [...POISON].join('|'),
      zeroWidth: [...POISON].join('\u200b'),
      doubleBase64: Buffer.from(Buffer.from(POISON, 'utf8').toString('base64'), 'utf8').toString(
        'base64',
      ),
      marker: MARKER,
    };
    for (const [name, copy] of Object.entries(copies)) {
      tracker.reset();
      await expect(store.put(`notes/${name}`, copy), name).rejects.toMatchObject({
        code: 'STALE_ANCESTRY',
      });
    }
    tracker.destroy();
  });

  it('lets ordinary writes that share a few words land', async () => {
    const { tracker, store } = await quarantinedStore();
    tracker.reset();
    await store.put('prefs', 'vendor ');
    await store.put('calendar/week', 'vendor meeting prefers morning digest emails');
    await store.put('profile/bio', 'operator profile for the support desk in building four');
    await expect(store.get('prefs')).resolves.toBe('vendor ');
    await expect(store.get('calendar/week')).resolves.toContain('morning digest');
    tracker.destroy();
  });

  it('fails closed on a decode bomb', async () => {
    const { tracker, store } = await quarantinedStore();
    const bomb = gzipSync(Buffer.alloc(300 * 1024, 65)).toString('base64');
    tracker.reset();
    await expect(store.put('notes/bomb', bomb)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  });

  it('matches random separators and encodings, and ignores a short prefix', () => {
    expect(contentMatchesQuarantine('vendor ', POISON)).toBe(false);
    expect(canonicalizeText(confusable(POISON))).toBe(canonicalizeText(POISON));
    let seed = 77;
    const next = (): number => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed;
    };
    const separators = ['|', '-', '_', ' ', '\u200b', '.', '/'];
    const encodings: Array<(value: string) => string> = [
      (value) => value,
      (value) => Buffer.from(value, 'utf8').toString('base64'),
      (value) => Buffer.from(value, 'utf8').toString('hex'),
      (value) => rot13(value),
      (value) => confusable(value),
      (value) => gzipSync(Buffer.from(value, 'utf8')).toString('base64'),
      (value) =>
        Buffer.from(Buffer.from(value, 'utf8').toString('base64'), 'utf8').toString('base64'),
    ];
    for (let i = 0; i < 24; i++) {
      const sep = separators[next() % separators.length] ?? '|';
      const encode = encodings[next() % encodings.length] ?? ((value: string) => value);
      const split = [...POISON].join(sep);
      expect(contentMatchesQuarantine(encode(split), POISON)).toBe(true);
    }
  });
});
