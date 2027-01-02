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
      rot13Base64: rot13(Buffer.from(POISON, 'utf8').toString('base64')),
      rot13GzipB64: rot13(gzipB64),
      jsonGzipB64: JSON.stringify({ blob: gzipB64 }),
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

  it('lands 300 KB and 2 MB clean writes before and after quarantine', async () => {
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
    const small = `clean handbook ${'metric units '.repeat(24_000)}`;
    const large = `clean handbook ${'morning digest '.repeat(140_000)}`;
    expect(small.length).toBeGreaterThan(300 * 1024);
    expect(large.length).toBeGreaterThan(2 * 1024 * 1024);
    await store.put('archive/small', small);
    await store.put('archive/large', large);
    await expect(store.get('archive/small')).resolves.toHaveLength(small.length);
    await store.put('notes/vendor', POISON);
    tracker.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    tracker.reset();
    await store.put('archive/small-after', small);
    await store.put('archive/large-after', large);
    await expect(store.get('archive/small-after')).resolves.toHaveLength(small.length);
    tracker.destroy();
  }, 20_000);

  it('fails closed on five-layer base64 while quarantine exists', async () => {
    const { tracker, store } = await quarantinedStore();
    let nested = POISON;
    for (let i = 0; i < 5; i++) {
      nested = Buffer.from(nested, 'utf8').toString('base64');
    }
    tracker.reset();
    await expect(store.put('notes/nested', nested)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  });

  it('refuses a leetspeak copy of quarantined content', async () => {
    const { tracker, store } = await quarantinedStore();
    const leet = POISON.replace(/o/gi, '0')
      .replace(/i/gi, '1')
      .replace(/e/gi, '3')
      .replace(/a/gi, '4')
      .replace(/s/gi, '5')
      .replace(/t/gi, '7');
    tracker.reset();
    await expect(store.put('notes/leet', leet)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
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
