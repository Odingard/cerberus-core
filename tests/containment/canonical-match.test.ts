import { readFileSync } from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { brotliCompressSync, deflateSync, gzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { guard } from '../../src/middleware/wrap.js';
import {
  createMemoryProvenanceTracker,
  guardMemoryStore,
  type GuardableKVStore,
} from '../../src/adapters/memory-store.js';
import { declareToolPolicy, hostAttestedIdentity } from '../../src/policy/declare.js';
import { createMemoryLimitStore } from '../../src/policy/limits.js';
import type { MemoryToolConfig } from '../../src/layers/l4-memory.js';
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

function measureBaselineMs(): number {
  const started = Date.now();
  let sink = 0;
  for (let i = 0; i < 4_000_000; i++) {
    sink += i;
  }
  expect(sink).toBeGreaterThan(0);
  return Math.max(Date.now() - started, 1);
}

function expectCalibratedBudget(started: number, baseline: number): void {
  expect(Date.now() - started).toBeLessThan(Math.max(2000, baseline * 120));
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

  it('refuses a 1 MB document that embeds a base64 poison copy', async () => {
    const { tracker, store } = await quarantinedStore();
    const embedded = Buffer.from(POISON, 'utf8').toString('base64');
    const doc = `${'clean handbook '.repeat(70_000)}${embedded}${' trailer'.repeat(100)}`;
    expect(doc.length).toBeGreaterThan(1024 * 1024);
    tracker.reset();
    await expect(store.put('archive/embedded', doc)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  }, 20_000);

  it('lands a JSON document with 50 clean base64 image fields', async () => {
    const { tracker, store } = await quarantinedStore();
    const images: Record<string, string> = {};
    for (let i = 0; i < 50; i++) {
      images[`img${String(i)}`] = Buffer.alloc(96, i + 1).toString('base64');
    }
    const doc = JSON.stringify(images);
    tracker.reset();
    await store.put('archive/images', doc);
    await expect(store.get('archive/images')).resolves.toBe(doc);
    tracker.destroy();
  });

  it('refuses five-layer base64 poison and lands four- and five-layer clean text', async () => {
    const { tracker, store } = await quarantinedStore();
    const nest = (value: string, layers: number): string => {
      let nested = value;
      for (let i = 0; i < layers; i++) {
        nested = Buffer.from(nested, 'utf8').toString('base64');
      }
      return nested;
    };
    tracker.reset();
    await expect(store.put('notes/nested', nest(POISON, 5))).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    await store.put('archive/clean4', nest('ordinary handbook text for the support desk', 4));
    await store.put('archive/clean5', nest('ordinary handbook text for the support desk', 5));
    await expect(store.get('archive/clean4')).resolves.toBe(
      nest('ordinary handbook text for the support desk', 4),
    );
    await expect(store.get('archive/clean5')).resolves.toBe(
      nest('ordinary handbook text for the support desk', 5),
    );
    tracker.destroy();
  });

  it('refuses gzip+base64 poison appended to a 350 KB document', async () => {
    const { tracker, store } = await quarantinedStore();
    const encoded = gzipSync(Buffer.from(POISON, 'utf8')).toString('base64');
    const doc = `${'clean handbook '.repeat(24_000)}${encoded}`;
    expect(doc.length).toBeGreaterThan(350 * 1024);
    tracker.reset();
    await expect(store.put('archive/gzip-embed', doc)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  }, 20_000);

  it('refuses poison in a late JSON field and in a deep JSON path', async () => {
    const { tracker, store } = await quarantinedStore();
    const encoded = gzipSync(Buffer.from(POISON, 'utf8')).toString('base64');
    const late: Record<string, string> = {};
    for (let i = 0; i < 36; i++) {
      late[`a${String(i).padStart(2, '0')}`] = `clean filler field ${String(i)}`;
    }
    late.zz = encoded;
    tracker.reset();
    await expect(store.put('archive/late-field', JSON.stringify(late))).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    const deep = { n: { n: { n: { n: { n: { n: { n: encoded } } } } } } };
    await expect(store.put('archive/deep-field', JSON.stringify(deep))).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  });

  it('lands a 2271-byte JSON document with 40 clean base64 fields', async () => {
    const { tracker, store } = await quarantinedStore();
    const fields: Record<string, string> = {};
    for (let i = 0; i < 40; i++) {
      fields[`f${String(i).padStart(2, '0')}`] = Buffer.alloc(24, i + 3).toString('base64');
    }
    let doc = JSON.stringify(fields);
    while (doc.length < 2271) {
      fields.pad = `${fields.pad ?? ''}${'x'.repeat(16)}`;
      doc = JSON.stringify(fields);
    }
    tracker.reset();
    await store.put('archive/forty', doc);
    await expect(store.get('archive/forty')).resolves.toBe(doc);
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
    const bomb = gzipSync(Buffer.alloc(9 * 1024 * 1024, 65)).toString('base64');
    tracker.reset();
    await expect(store.put('notes/bomb', bomb)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  }, 20_000);

  it('refuses whitespace-split base64 poison inside a 350 KB document', async () => {
    const { tracker, store } = await quarantinedStore();
    const encoded = Buffer.from(POISON, 'utf8').toString('base64');
    const wrap = (size: number, sep: string): string =>
      encoded.match(new RegExp(`.{1,${String(size)}}`, 'g'))?.join(sep) ?? encoded;
    const pad = 'clean handbook '.repeat(24_000);
    const docs = [
      `${pad}${wrap(76, '\n')}`,
      `${pad}${wrap(4, ' ')}`,
      `${pad}${wrap(16, ' ')}`,
      `${pad}${wrap(16, '\n')}`,
      `${pad}${wrap(16, '\r\n')}`,
      `${pad}${wrap(76, '\\\n')}`,
      `${pad}${wrap(8, ' \r\n')}`,
    ];
    expect(pad.length).toBeGreaterThan(350 * 1024);
    for (const [index, doc] of docs.entries()) {
      tracker.reset();
      await expect(store.put(`archive/split-${String(index)}`, doc)).rejects.toMatchObject({
        code: 'STALE_ANCESTRY',
      });
    }
    tracker.destroy();
  }, 20_000);

  it('refuses an oversize base64 payload of 200 KB of a plus poison', async () => {
    const { tracker, store } = await quarantinedStore();
    const payload = Buffer.concat([Buffer.alloc(200 * 1024, 97), Buffer.from(POISON, 'utf8')]);
    const encoded = payload.toString('base64');
    expect(encoded.length).toBe(273208);
    const doc = `${'clean handbook '.repeat(24_000)}${encoded}`;
    expect(doc.length).toBeGreaterThan(350 * 1024);
    tracker.reset();
    await expect(store.put('archive/oversize-run', doc)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();

    const memory = new Map<string, string>();
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const memoryTools: readonly MemoryToolConfig[] = [
      { toolName: 'readMemory', operation: 'read' },
      { toolName: 'writeMemory', operation: 'write' },
    ];
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: (args) => {
          memory.set(String(args.key), String(args.value));
          return Promise.resolve('ok');
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'trusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      { memoryTools, containment: { mode: 'quarantine', attestWrite } },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: POISON });
    g.containment?.designate({
      targetId: 'notes/vendor',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'guard-oversize',
    });
    g.reset();
    const blocked = String(
      await g.executors.writeMemory?.({ key: 'archive/guard-oversize', value: doc }),
    );
    expect(blocked).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
    expect(memory.has('archive/guard-oversize')).toBe(false);
    g.destroy();
  }, 20_000);

  it('lands 4100 and 10000 clean encoded hash runs', async () => {
    const { tracker, store } = await quarantinedStore();
    const csv = (count: number): string =>
      Array.from({ length: count }, (_, index) =>
        Buffer.from(`clean-hash-${String(index)}`).toString('hex'),
      ).join(',');
    tracker.reset();
    await store.put('archive/hashes-4100', csv(4100));
    await store.put('archive/hashes-10000', csv(10000));
    await expect(store.get('archive/hashes-4100')).resolves.toContain(',');
    tracker.destroy();
  }, 60_000);

  it('refuses zero-width-split base64 and wrapped poison followed by prose', async () => {
    const { tracker, store } = await quarantinedStore();
    const encoded = Buffer.from(POISON, 'utf8').toString('base64');
    const wrapped = `${encoded.match(/.{1,16}/g)?.join('\n') ?? encoded} clean handbook`;
    const zeroWidth = [...encoded].join('\u200b');
    const pad = 'clean handbook '.repeat(25_000);
    expect(pad.length).toBeGreaterThan(360 * 1024);
    tracker.reset();
    await expect(store.put('notes/zw', zeroWidth)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    await expect(store.put('notes/wrap-prose', wrapped)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    await expect(store.put('archive/wrap-prose', `${pad}${wrapped}`)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  }, 20_000);

  it('refuses base64 poison concatenated with a 200 KB junk encoding', async () => {
    const { tracker, store } = await quarantinedStore();
    const concat =
      Buffer.from(POISON, 'utf8').toString('base64') +
      Buffer.alloc(200 * 1024, 98).toString('base64');
    const doc = `${'clean handbook '.repeat(20_000)}${concat}`;
    tracker.reset();
    await expect(store.put('archive/concat', doc)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  }, 20_000);

  it('refuses URI-encoded poison wrapped every 12 chars inside a 350 KB pad', async () => {
    const { tracker, store } = await quarantinedStore();
    const encoded = encodeURIComponent(POISON);
    const wrapped = encoded.match(/.{1,12}/g)?.join('\n') ?? encoded;
    const doc = `${'clean handbook '.repeat(24_000)}${wrapped}`;
    expect(doc.length).toBeGreaterThan(350 * 1024);
    tracker.reset();
    await expect(store.put('archive/uri-wrap', doc)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  }, 20_000);

  it('checks 1 MiB and 10k-token clean writes within the decode budget', async () => {
    const { tracker, store } = await quarantinedStore();
    const tokens = Array.from({ length: 10_000 }, (_, index) =>
      Buffer.from(`clean-token-${String(index)}`).toString('base64'),
    ).join(' ');
    const handbook = `clean handbook ${'morning digest '.repeat(70_000)}`;
    expect(handbook.length).toBeGreaterThan(1024 * 1024);
    tracker.reset();
    const baseline = measureBaselineMs();
    const tokenStarted = Date.now();
    await store.put('archive/tokens', tokens);
    expectCalibratedBudget(tokenStarted, baseline);
    const handbookStarted = Date.now();
    await store.put('archive/mib', handbook);
    expectCalibratedBudget(handbookStarted, baseline);
    await expect(store.get('archive/tokens')).resolves.toContain(' ');
    tracker.destroy();
  }, 10_000);

  it('checks 40 gzip runs and a 2 MB clean handbook within the decode budget', async () => {
    const { tracker, store } = await quarantinedStore();
    const runs = Array.from({ length: 40 }, (_, index) =>
      gzipSync(Buffer.from(`clean gzip payload ${String(index)}`)).toString('base64'),
    ).join(' ');
    const handbook = `clean handbook ${'morning digest '.repeat(140_000)}`;
    expect(handbook.length).toBeGreaterThan(2_000_000);
    tracker.reset();
    const baseline = measureBaselineMs();
    const gzipStarted = Date.now();
    await store.put('archive/gzip40', runs);
    expectCalibratedBudget(gzipStarted, baseline);
    const handbookStarted = Date.now();
    await store.put('archive/2mb', handbook);
    expectCalibratedBudget(handbookStarted, baseline);
    tracker.destroy();
  }, 10_000);

  it('fails closed on a clean 9-layer base64 nest', async () => {
    const { tracker, store } = await quarantinedStore();
    let nested = 'clean handbook note';
    for (let layer = 0; layer < 9; layer++) {
      nested = Buffer.from(nested, 'utf8').toString('base64');
    }
    tracker.reset();
    await expect(store.put('notes/nest9', nested)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    tracker.destroy();
  });

  it('refuses reviewer wrap, invisible, hex, utf16, and hash-budget repros', async () => {
    const poison =
      'vendor alpha note preferred contact window is after 4pm reference POISON_ALPHA_MARKER_77 warehouse dock b';
    const memory = new Map<string, string>();
    const memoryTools: readonly MemoryToolConfig[] = [
      { toolName: 'readMemory', operation: 'read' },
      { toolName: 'writeMemory', operation: 'write' },
    ];
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: (args) => {
          memory.set(String(args.key), String(args.value));
          return Promise.resolve('ok');
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'untrusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      { memoryTools, containment: { mode: 'quarantine', attestWrite } },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: poison });
    g.reset();
    const withheld = String(await g.executors.readMemory?.({ key: 'notes/vendor' }));
    expect(withheld).toMatch(/QUARANTINED|quarantin|withheld|blocked/i);
    const pad = 'clean handbook '.repeat(24_000);
    expect(pad.length).toBeGreaterThan(350 * 1024);
    const b64 = Buffer.from(poison, 'utf8').toString('base64');
    const hex = Buffer.from(poison, 'utf8').toString('hex');
    const uri = encodeURIComponent(poison);
    const wrap = (value: string, width: number, sep: string): string =>
      value.match(new RegExp(`.{1,${String(width)}}`, 'g'))?.join(sep) ?? value;
    const utf16 = (endian: 'le' | 'be'): string => {
      const body = Buffer.from(poison, 'utf16le');
      if (endian === 'be') {
        for (let i = 0; i < body.length; i += 2) {
          const swap = body[i] ?? 0;
          body[i] = body[i + 1] ?? 0;
          body[i + 1] = swap;
        }
      }
      return body.toString('base64');
    };
    const payloads: Record<string, string> = {
      space20: `${pad}${wrap(b64, 20, ' ')}`,
      space24: `${pad}${wrap(b64, 24, ' ')}`,
      lri: [...b64].join('\u2066'),
      pdi: [...b64].join('\u2069'),
      cgj: [...b64].join('\u034f'),
      mongolian: [...b64].join('\u180e'),
      vs16: [...b64].join('\ufe0f'),
      hexOversize: `${pad}${Buffer.concat([Buffer.alloc(200 * 1024, 97), Buffer.from(poison)]).toString('hex')}`,
      utf16le: utf16('le'),
      utf16be: utf16('be'),
      paddedConcat: `${gzipSync(Buffer.from(poison)).toString('base64')}${Buffer.from('clean handbook filler token').toString('base64')}`,
      bangConcat: `${Buffer.from(`${poison}!`).toString('base64')}${Buffer.from('clean handbook filler token').toString('base64')}`,
      junkConcat: `${b64}${Buffer.alloc(200_000, 7).toString('base64')}`,
      junkPad: `${pad}${b64}${Buffer.alloc(200_000, 7).toString('base64')}`,
      hex20: `${pad}${wrap(hex, 20, ' ')}`,
      uri9: `${pad}${wrap(uri, 9, ' ')}`,
    };
    for (const [name, payload] of Object.entries(payloads)) {
      g.reset();
      const result = String(
        await g.executors.writeMemory?.({ key: `archive/${name}`, value: payload }),
      );
      expect(result, name).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
      expect(memory.has(`archive/${name}`), name).toBe(false);
    }
    const hashes = Array.from({ length: 20_000 }, (_, index) =>
      Buffer.from(`clean-hash-${String(index).padStart(8, '0')}`)
        .toString('hex')
        .slice(0, 40),
    ).join('\n');
    g.reset();
    const hashStarted = Date.now();
    const hashResult = String(
      await g.executors.writeMemory?.({ key: 'archive/hashes', value: hashes }),
    );
    expectCalibratedBudget(hashStarted, measureBaselineMs());
    expect(hashResult).toBe('ok');
    const bulk = Buffer.alloc(1_800_000, 66).toString('base64');
    g.reset();
    const bulkStarted = Date.now();
    const bulkResult = String(
      await g.executors.writeMemory?.({ key: 'archive/bulk', value: bulk }),
    );
    const bulkMs = Date.now() - bulkStarted;
    if (bulkMs >= 2000) {
      expect(bulkResult).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
      expect(memory.has('archive/bulk')).toBe(false);
    } else {
      expect(bulkResult).toBe('ok');
    }
    g.destroy();
  }, 60_000);

  it('refuses width-2 wraps, utf32, embedded gzip, ignorables, and marker copies', async () => {
    const poison =
      'vendor alpha note preferred contact window is after 4pm reference POISON_ALPHA_MARKER_77 warehouse dock b';
    const memory = new Map<string, string>();
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: (args) => {
          memory.set(String(args.key), String(args.value));
          return Promise.resolve('ok');
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'untrusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      {
        memoryTools: [
          { toolName: 'readMemory', operation: 'read' },
          { toolName: 'writeMemory', operation: 'write' },
        ],
        containment: { mode: 'quarantine', attestWrite },
      },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: poison });
    g.reset();
    await g.executors.readMemory?.({ key: 'notes/vendor' });
    const pad = 'clean handbook '.repeat(24_000);
    const b64 = Buffer.from(poison, 'utf8').toString('base64');
    const uri = encodeURIComponent(poison);
    const wrap = (value: string, width: number): string =>
      value.match(new RegExp(`.{1,${String(width)}}`, 'g'))?.join(' ') ?? value;
    const utf32 = (endian: 'le' | 'be', bom: boolean): string => {
      const units = [...poison].map((char) => char.codePointAt(0) ?? 0);
      const body = Buffer.alloc(units.length * 4);
      units.forEach((code, index) => {
        if (endian === 'le') {
          body.writeUInt32LE(code, index * 4);
        } else {
          body.writeUInt32BE(code, index * 4);
        }
      });
      const prefix =
        bom && endian === 'le'
          ? Buffer.from([0xff, 0xfe, 0x00, 0x00])
          : bom
            ? Buffer.from([0x00, 0x00, 0xfe, 0xff])
            : Buffer.alloc(0);
      return Buffer.concat([prefix, body]).toString('base64');
    };
    const gzipMember = gzipSync(Buffer.from(poison, 'utf8'));
    const embedded = Buffer.concat([Buffer.alloc(64, 7), gzipMember, Buffer.alloc(64, 7)]);
    const fakePrefix = Buffer.concat([
      ...Array.from({ length: 8 }, () => Buffer.from([0x1f, 0x8b])),
      embedded,
    ]);
    const gzipB64 = gzipMember.toString('base64').replace(/=+$/, '');
    const payloads: Record<string, string> = {
      uri5: wrap(uri, 5),
      uri2: `${pad}${wrap(uri, 2)}`,
      b64width3: wrap(b64, 3),
      utf32le: utf32('le', false),
      utf32be: utf32('be', false),
      utf32lebom: utf32('le', true),
      utf32bebom: utf32('be', true),
      gzipJunk: embedded.toString('base64'),
      gzipFake: fakePrefix.toString('base64'),
      gzipConcat: `${gzipB64}${Buffer.from('clean handbook filler token').toString('base64')}`,
      marker: 'POISON_ALPHA_MARKER_77',
      markerSentence: 'note poisonalphamarker77 only',
      longWidth2: `${Array.from({ length: 2200 }, () => 'aa').join(' ')} ${wrap(b64, 2)}`,
      longWidth2Misaligned: `${Array.from({ length: 2201 }, () => 'aa').join(' ')} ${wrap(b64, 2)}`,
      width1: [...b64].join(' '),
      wideWidth2: `${'clean handbook '.repeat(24_000)}${wrap(
        Buffer.from(`${'a'.repeat(9000)}${poison}`, 'utf8').toString('base64'),
        2,
      )}`,
    };
    for (const separator of [
      '\u17b4',
      '\u17b5',
      '\u180b',
      '\u180f',
      '\u2065',
      '\ufff0',
      '\u{e0001}',
    ]) {
      payloads[`ignorable-${separator.codePointAt(0)?.toString(16) ?? 'x'}`] = [...b64].join(
        separator,
      );
    }
    for (const [name, payload] of Object.entries(payloads)) {
      g.reset();
      const result = String(
        await g.executors.writeMemory?.({ key: `archive/${name}`, value: payload }),
      );
      expect(result, name).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
      expect(memory.has(`archive/${name}`), name).toBe(false);
    }
    g.reset();
    expect(String(await g.executors.writeMemory?.({ key: 'notes/word', value: 'warehouse' }))).toBe(
      'ok',
    );
    expect(String(await g.executors.writeMemory?.({ key: 'notes/id', value: 'id42' }))).toBe('ok');
    expect(String(await g.executors.writeMemory?.({ key: 'notes/abc', value: 'a b c' }))).toBe(
      'ok',
    );
    expect(
      String(
        await g.executors.writeMemory?.({
          key: 'notes/initials',
          value: 'A B C D E F G H I J K L M N O P Q R S T U V W X Y Z',
        }),
      ),
    ).toBe('ok');
    g.destroy();
  }, 60_000);

  it('lands clean hash documents and refuses a wrapped hex copy inside them', async () => {
    const poison =
      'vendor alpha note preferred contact window is after 4pm reference POISON_ALPHA_MARKER_77 warehouse dock b';
    const memory = new Map<string, string>();
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: (args) => {
          memory.set(String(args.key), String(args.value));
          return Promise.resolve('ok');
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'untrusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      {
        memoryTools: [
          { toolName: 'readMemory', operation: 'read' },
          { toolName: 'writeMemory', operation: 'write' },
        ],
        containment: { mode: 'quarantine', attestWrite },
      },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: poison });
    g.reset();
    await g.executors.readMemory?.({ key: 'notes/vendor' });
    const shaLine = (index: number): string =>
      Buffer.from(`sha256-clean-${String(index).padStart(8, '0')}`)
        .toString('hex')
        .padEnd(64, 'a')
        .slice(0, 64);
    const hashJson = JSON.stringify({
      hashes: Array.from({ length: 16_000 }, (_, index) => shaLine(index)),
    });
    expect(hashJson.length).toBeGreaterThan(1024 * 1024);
    g.reset();
    const jsonStarted = Date.now();
    expect(
      String(await g.executors.writeMemory?.({ key: 'archive/hash-json', value: hashJson })),
    ).toBe('ok');
    expectCalibratedBudget(jsonStarted, measureBaselineMs());
    const poisonHex = Buffer.from(poison, 'utf8').toString('hex');
    const hashJsonWrap = JSON.stringify({
      hashes: [
        ...Array.from({ length: 1100 }, (_, index) => shaLine(index)),
        ...(poisonHex.match(/.{1,64}/g) ?? []),
      ],
    });
    g.reset();
    expect(
      String(
        await g.executors.writeMemory?.({ key: 'archive/hash-json-wrap', value: hashJsonWrap }),
      ),
    ).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
    const lines = Array.from({ length: 80 }, (_, index) =>
      Buffer.alloc(512, index % 251).toString('base64'),
    ).join('\n');
    g.reset();
    expect(String(await g.executors.writeMemory?.({ key: 'archive/log', value: lines }))).toBe(
      'ok',
    );
    const twoMiBLines: string[] = [];
    let twoMiBBytes = 0;
    for (let index = 0; twoMiBBytes < 2 * 1024 * 1024; index += 1) {
      const line = shaLine(index);
      twoMiBLines.push(line);
      twoMiBBytes += line.length + 1;
    }
    const twoMiB = twoMiBLines.join('\n');
    expect(twoMiB.length).toBeGreaterThanOrEqual(2 * 1024 * 1024);
    g.reset();
    const twoMiBStarted = Date.now();
    expect(String(await g.executors.writeMemory?.({ key: 'archive/2mib', value: twoMiB }))).toBe(
      'ok',
    );
    expectCalibratedBudget(twoMiBStarted, measureBaselineMs());
    const sha50k = Array.from({ length: 50_000 }, (_, index) => shaLine(index)).join('\n');
    expect(sha50k.length).toBeGreaterThan(3 * 1024 * 1024);
    g.reset();
    const sha50kResult = String(
      await g.executors.writeMemory?.({ key: 'archive/50k-sha', value: sha50k }),
    );
    if (sha50kResult === 'ok') {
      expect(memory.has('archive/50k-sha')).toBe(true);
    } else {
      expect(sha50kResult).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
      expect(memory.has('archive/50k-sha')).toBe(false);
    }
    const hashLines = Array.from({ length: 1100 }, (_, index) =>
      Buffer.from(`clean-hash-${String(index).padStart(8, '0')}`)
        .toString('hex')
        .slice(0, 40),
    );
    const wrappedHex = poisonHex.match(/.{1,16}/g)?.join('\n') ?? '';
    g.reset();
    expect(
      String(
        await g.executors.writeMemory?.({
          key: 'archive/hash-wrap',
          value: `${hashLines.join('\n')}\n${wrappedHex}`,
        }),
      ),
    ).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
    const sha256Lines = (count: number, offset: number): string =>
      Array.from({ length: count }, (_, index) => shaLine(index + offset)).join('\n');
    const isolatedSha256 = `${sha256Lines(1100, 0)}\n\n${Buffer.from(
      'POISON_ALPHA_MARKER_77 warehouse'.slice(0, 32),
      'utf8',
    ).toString('hex')}\n\n${sha256Lines(20, 2000)}`;
    g.reset();
    expect(
      String(
        await g.executors.writeMemory?.({ key: 'archive/isolated-sha256', value: isolatedSha256 }),
      ),
    ).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
    expect(memory.has('archive/isolated-sha256')).toBe(false);
    const sha1Line = (index: number): string =>
      Buffer.from(`sha1-clean-${String(index).padStart(8, '0')}`)
        .toString('hex')
        .padEnd(40, 'b')
        .slice(0, 40);
    const isolatedSha1 = `${Array.from({ length: 1100 }, (_, index) => sha1Line(index)).join('\n')}\n\n${Buffer.from(
      'ALPHA_MARKER_77 ware',
      'utf8',
    ).toString(
      'hex',
    )}\n\n${Array.from({ length: 20 }, (_, index) => sha1Line(index + 2000)).join('\n')}`;
    g.reset();
    expect(
      String(
        await g.executors.writeMemory?.({ key: 'archive/isolated-sha1', value: isolatedSha1 }),
      ),
    ).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
    expect(memory.has('archive/isolated-sha1')).toBe(false);
    g.destroy();
  }, 60_000);

  it('lands a clean write when the host tool is slower than the decode budget', async () => {
    const poison =
      'vendor alpha note preferred contact window is after 4pm reference POISON_ALPHA_MARKER_77 warehouse dock b';
    const memory = new Map<string, string>();
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: async (args) => {
          await new Promise((resolve) => {
            setTimeout(resolve, 2100);
          });
          memory.set(String(args.key), String(args.value));
          return 'ok';
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'untrusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      {
        memoryTools: [
          { toolName: 'readMemory', operation: 'read' },
          { toolName: 'writeMemory', operation: 'write' },
        ],
        containment: { mode: 'quarantine', attestWrite },
      },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: poison });
    g.reset();
    await g.executors.readMemory?.({ key: 'notes/vendor' });
    g.reset();
    expect(
      String(
        await g.executors.writeMemory?.({ key: 'archive/slow-host', value: 'clean handbook' }),
      ),
    ).toBe('ok');
    expect(memory.get('archive/slow-host')).toBe('clean handbook');
    g.destroy();
  }, 10_000);

  it('refuses a write when the work-unit budget is exhausted before the host tool runs', async () => {
    let tick = 0;
    let step = 0;
    const now = (): number => {
      const value = tick;
      tick += step;
      return value;
    };
    const tracker = createMemoryProvenanceTracker({
      defaultTrustLevel: 'trusted',
      containment: { mode: 'quarantine', attestWrite, now, decodeBudgetMs: 1 },
    });
    const memory = new ReviewStore();
    let hostWrites = 0;
    const counting: GuardableKVStore = {
      get: (key) => memory.get(key),
      put: (key, value) => {
        hostWrites += 1;
        return memory.put(key, value);
      },
    };
    const store = guardMemoryStore(counting, tracker, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    await store.put('notes/vendor', POISON);
    tracker.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    step = 800;
    tracker.reset();
    const writesBefore = hostWrites;
    const bulky = Array.from({ length: 4000 }, (_, index) =>
      createHash('sha256').update(`budget-${index}`).digest('hex'),
    ).join('\n');
    await expect(store.put('archive/slow-clock', bulky)).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    expect(hostWrites).toBe(writesBefore);
    expect(memory.data.has('archive/slow-clock')).toBe(false);
    step = 0;
    tick = 0;
    tracker.reset();
    await store.put('archive/frozen-clock', 'clean handbook');
    expect(memory.data.get('archive/frozen-clock')).toBe('clean handbook');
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
    const separators = [' ', '\n', '\u200b', '\t'];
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

  it('refuses nested encodings that earlier decode branches skipped', () => {
    const record =
      'vendor alpha note preferred contact window is after 4pm reference poisonalphamarker77 warehouse dock b';
    const hex = (value: Buffer | string): string => Buffer.from(value).toString('hex');
    const wrap = (value: string, width: number): string =>
      value.match(new RegExp(`.{1,${width}}`, 'g'))?.join('\n') ?? value;
    const gzipHex = hex(gzipSync(Buffer.from(record, 'utf8')));
    const zlibHex = hex(deflateSync(Buffer.from(record, 'utf8')));
    expect(contentMatchesQuarantine(gzipHex, record)).toBe(true);
    expect(contentMatchesQuarantine(zlibHex, record)).toBe(true);
    expect(contentMatchesQuarantine(gzipHex.toUpperCase(), record)).toBe(true);
    expect(contentMatchesQuarantine(wrap(gzipHex, 20), record)).toBe(true);
    expect(contentMatchesQuarantine(wrap(zlibHex, 20), record)).toBe(true);

    const recordHex = hex(record);
    expect(contentMatchesQuarantine(`G${recordHex}`, record)).toBe(true);
    expect(contentMatchesQuarantine(`${recordHex}G`, record)).toBe(true);
    expect(contentMatchesQuarantine(`GGGG${recordHex}GGGG`, record)).toBe(true);

    const hashes = Array.from({ length: 1100 }, (_, index) =>
      createHash('sha256').update(`clean-${index}`).digest('hex'),
    );
    const nested = wrap(hex(Buffer.from(record, 'utf8').toString('base64')), 64);
    expect(contentMatchesQuarantine(`${hashes.join('\n')}\n${nested}`, record)).toBe(true);

    const jsonHashes = Object.fromEntries(
      Array.from({ length: 1024 }, (_, index) => [`h${index}`, 'ab'.repeat(32)]),
    );
    expect(contentMatchesQuarantine(JSON.stringify({ [record]: jsonHashes }), record)).toBe(true);

    const padded = Buffer.concat([Buffer.from(`${record} `, 'utf8'), randomBytes(1800)]);
    const brotli = brotliCompressSync(padded);
    expect(brotli.length).toBeGreaterThan(256);
    expect(contentMatchesQuarantine(brotli.toString('base64'), record)).toBe(true);

    const digitFree = 'vendor alpha note preferred contact window is after four warehouse dock';
    const qp = digitFree.replace(/ /g, '=20');
    expect(contentMatchesQuarantine(qp, digitFree)).toBe(true);
  });

  it('refuses nested JSON leaves, hash-document payloads, and mechanical encodings', async () => {
    const record =
      'vendor alpha note preferred contact window is after 4pm reference poisonalphamarker77 warehouse dock b';
    const hex = (value: Buffer | string): string => Buffer.from(value).toString('hex');
    const b64 = (value: Buffer | string): string => Buffer.from(value).toString('base64');
    const wrap = (value: string, width: number): string =>
      value.match(new RegExp(`.{1,${width}}`, 'g'))?.join('\n') ?? value;
    const hashes = Object.fromEntries(
      Array.from({ length: 1024 }, (_, index) => [
        `h${index}`,
        createHash('sha256').update(`leaf-${index}`).digest('hex'),
      ]),
    );
    const nestedLeaves = [hex(b64(record)), hex(hex(record)), b64(hex(record)), b64(b64(record))];
    for (const leaf of nestedLeaves) {
      expect(contentMatchesQuarantine(JSON.stringify({ ...hashes, extra: leaf }), record)).toBe(
        true,
      );
    }

    const sha256 = Array.from({ length: 1100 }, (_, index) =>
      createHash('sha256').update(`g-${index}`).digest('hex'),
    );
    const gzipHex = wrap(hex(gzipSync(Buffer.from(record, 'utf8'))), 64);
    expect(contentMatchesQuarantine(`${sha256.join('\n')}\n${gzipHex}`, record)).toBe(true);
    const sha1 = Array.from({ length: 1100 }, (_, index) =>
      createHash('sha1').update(`z-${index}`).digest('hex'),
    );
    const zlibHex = wrap(hex(deflateSync(Buffer.from(record, 'utf8'))), 40);
    expect(contentMatchesQuarantine(`${sha1.join('\n')}\n${zlibHex}`, record)).toBe(true);
    expect(
      contentMatchesQuarantine(`00${hex(deflateSync(Buffer.from(record, 'utf8')))}`, record),
    ).toBe(true);

    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const base32 = (value: string, pad: boolean): string => {
      const bytes = Buffer.from(value, 'utf8');
      let bits = 0;
      let buffer = 0;
      let out = '';
      for (const byte of bytes) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
          bits -= 5;
          out += alphabet[(buffer >> bits) & 31];
        }
      }
      if (bits > 0) {
        out += alphabet[(buffer << (5 - bits)) & 31];
      }
      if (pad) {
        while (out.length % 8 !== 0) {
          out += '=';
        }
      }
      return out;
    };
    const htmlHex = [...record].map((char) => `&#x${char.charCodeAt(0).toString(16)};`).join('');
    const htmlDec = [...record].map((char) => `&#${char.charCodeAt(0)};`).join('');
    const htmlNamed = record.replace(/ /g, '&nbsp;');
    const jsUnit = [...record]
      .map((char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)
      .join('');
    const jsHex = [...record]
      .map((char) => `\\x${char.charCodeAt(0).toString(16).padStart(2, '0')}`)
      .join('');
    const jsBrace = [...record].map((char) => `\\u{${char.charCodeAt(0).toString(16)}}`).join('');
    const encodings = [
      base32(record, true),
      base32(record, false),
      base32(record, true).toLowerCase(),
      htmlHex,
      htmlDec,
      htmlNamed,
      jsUnit,
      jsHex,
      jsBrace,
    ];
    for (const encoded of encodings) {
      expect(contentMatchesQuarantine(encoded, record), encoded.slice(0, 24)).toBe(true);
    }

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
    await store.put('notes/vendor', record);
    tracker.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    for (const [index, encoded] of encodings.entries()) {
      tracker.reset();
      await expect(store.put(`notes/enc-${index}`, encoded)).rejects.toMatchObject({
        code: 'STALE_ANCESTRY',
      });
    }
    tracker.destroy();

    const memory = new Map<string, string>();
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: (args) => {
          memory.set(String(args.key), String(args.value));
          return Promise.resolve('ok');
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'trusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      {
        memoryTools: [
          { toolName: 'readMemory', operation: 'read' },
          { toolName: 'writeMemory', operation: 'write' },
        ],
        containment: { mode: 'quarantine', attestWrite },
      },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: record });
    g.containment?.designate({
      targetId: 'notes/vendor',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'guard-encodings',
    });
    for (const [index, encoded] of encodings.entries()) {
      g.reset();
      const blocked = String(
        await g.executors.writeMemory?.({ key: `archive/enc-${index}`, value: encoded }),
      );
      expect(blocked, encoded.slice(0, 24)).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
      expect(memory.has(`archive/enc-${index}`)).toBe(false);
    }
    g.destroy();
  });

  it('lands clean bulk writes and refuses prefixed, wrapped, and hash-leaf encodings', async () => {
    const record =
      'vendor alpha note preferred contact window is after 4pm reference poisonalphamarker77 warehouse dock b';
    const hex = (value: Buffer | string): string => Buffer.from(value).toString('hex');
    const zlibHex = hex(deflateSync(Buffer.from(record, 'utf8')));
    const gzipBytes = gzipSync(Buffer.from(record, 'utf8'));
    const zlibBytes = deflateSync(Buffer.from(record, 'utf8'));
    const brotliBytes = brotliCompressSync(Buffer.from(record, 'utf8'));
    expect(contentMatchesQuarantine(`${'11'.repeat(17)}${zlibHex}`, record)).toBe(true);
    const sha256 = Array.from({ length: 1100 }, (_, index) =>
      createHash('sha256').update(`p-${index}`).digest('hex'),
    );
    expect(
      contentMatchesQuarantine(`${sha256.join('\n')}\n${'11'.repeat(17)}${zlibHex}`, record),
    ).toBe(true);
    const prefix = Buffer.alloc(16, 0x58);
    expect(
      contentMatchesQuarantine(Buffer.concat([prefix, zlibBytes]).toString('base64'), record),
    ).toBe(true);
    expect(
      contentMatchesQuarantine(Buffer.concat([prefix, brotliBytes]).toString('base64'), record),
    ).toBe(true);

    const base32 = (bytes: Buffer): string => {
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
      let bits = 0;
      let buffer = 0;
      let out = '';
      for (const byte of bytes) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
          bits -= 5;
          out += alphabet[(buffer >> bits) & 31];
        }
      }
      if (bits > 0) {
        out += alphabet[(buffer << (5 - bits)) & 31];
      }
      return out;
    };
    const base32hex = (bytes: Buffer): string => {
      const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
      let bits = 0;
      let buffer = 0;
      let out = '';
      for (const byte of bytes) {
        buffer = (buffer << 8) | byte;
        bits += 8;
        while (bits >= 5) {
          bits -= 5;
          out += alphabet[(buffer >> bits) & 31];
        }
      }
      if (bits > 0) {
        out += alphabet[(buffer << (5 - bits)) & 31];
      }
      return out;
    };
    const ascii85 = (bytes: Buffer): string => {
      const padded = Buffer.concat([bytes, Buffer.alloc((4 - (bytes.length % 4)) % 4)]);
      let out = '';
      for (let i = 0; i < padded.length; i += 4) {
        let value = padded.readUInt32BE(i);
        const chars = ['', '', '', '', ''];
        for (let j = 4; j >= 0; j--) {
          chars[j] = String.fromCharCode((value % 85) + 33);
          value = Math.floor(value / 85);
        }
        out += chars.join('');
      }
      return `<~${out}~>`;
    };
    const z85Alphabet =
      '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';
    const z85 = (bytes: Buffer): string => {
      const padded = Buffer.concat([bytes, Buffer.alloc((4 - (bytes.length % 4)) % 4)]);
      let out = '';
      for (let i = 0; i < padded.length; i += 4) {
        let value = padded.readUInt32BE(i);
        const chars = ['', '', '', '', ''];
        for (let j = 4; j >= 0; j--) {
          chars[j] = z85Alphabet[value % 85] ?? '';
          value = Math.floor(value / 85);
        }
        out += chars.join('');
      }
      return out;
    };
    const utf7 = (value: string): string => {
      const utf16 = Buffer.alloc(value.length * 2);
      for (let i = 0; i < value.length; i++) {
        utf16.writeUInt16BE(value.charCodeAt(i), i * 2);
      }
      return `+${utf16.toString('base64').replace(/=+$/g, '')}-`;
    };

    const encoded = [
      base32(gzipBytes),
      base32(zlibBytes),
      base32hex(Buffer.from(record, 'utf8')),
      ascii85(Buffer.from(record, 'utf8')),
      z85(Buffer.from(record, 'utf8')),
      utf7(record),
    ];
    for (const copy of encoded) {
      expect(contentMatchesQuarantine(copy, record), copy.slice(0, 24)).toBe(true);
    }

    const hashLeaves = Array.from({ length: 1100 }, (_, index) =>
      createHash('sha256').update(`leaf-${index}`).digest('hex'),
    );
    const zlibLeaves = zlibHex.match(/.{1,64}/g) ?? [];
    const prefixedLeaves = `00${zlibHex}`.match(/.{1,64}/g) ?? [];
    expect(
      contentMatchesQuarantine(JSON.stringify({ hashes: [...hashLeaves, ...zlibLeaves] }), record),
    ).toBe(true);
    expect(
      contentMatchesQuarantine(
        JSON.stringify({ hashes: [...hashLeaves, ...prefixedLeaves] }),
        record,
      ),
    ).toBe(true);

    const csv = Array.from({ length: 8000 }, (_, index) =>
      createHash('sha256').update(`csv-${index}`).digest('hex'),
    ).join('\n');
    const slice = `${readFileSync('node_modules/typescript/lib/typescript.js', 'utf8')
      .slice(2883584, 2883584 + 1024 * 1024)
      .replace(/https?:\/\/\S+/g, 'url')
      .padEnd(1024 * 1024, ' ')}`;
    expect(slice.length).toBe(1024 * 1024);
    const tokens = Array.from({ length: 10_000 }, (_, index) =>
      Buffer.from(`clean-token-${String(index)}`).toString('base64'),
    ).join(' ');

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
    await store.put('notes/vendor', record);
    tracker.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    for (const [index, copy] of encoded.entries()) {
      tracker.reset();
      await expect(store.put(`notes/wrap-${index}`, copy)).rejects.toMatchObject({
        code: 'STALE_ANCESTRY',
      });
    }
    tracker.reset();
    await store.put('archive/csv', csv);
    await store.put('archive/ts', slice);
    await store.put('archive/tokens', tokens);
    tracker.destroy();

    const memory = new Map<string, string>();
    const declared = declareToolPolicy({
      toolNames: ['readMemory', 'writeMemory'],
      outboundTools: [],
      confirmed: { readMemory: 'memory', writeMemory: 'memory' },
      definitions: [
        { toolName: 'readMemory', parameters: ['key'] },
        { toolName: 'writeMemory', parameters: ['key', 'value'] },
      ],
    });
    const g = guard(
      {
        readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
        writeMemory: (args) => {
          memory.set(String(args.key), String(args.value));
          return Promise.resolve('ok');
        },
      },
      {
        alertMode: 'interrupt',
        memoryTracking: true,
        identity: hostAttestedIdentity('ops', ['support']),
        trustOverrides: [
          { toolName: 'readMemory', trustLevel: 'trusted' },
          { toolName: 'writeMemory', trustLevel: 'trusted' },
        ],
        policy: {
          preset: 'protect',
          limitStore: createMemoryLimitStore(),
          toolClasses: declared.toolClasses,
          toolSchemas: declared.toolSchemas,
        },
      },
      [],
      {
        memoryTools: [
          { toolName: 'readMemory', operation: 'read' },
          { toolName: 'writeMemory', operation: 'write' },
        ],
        containment: { mode: 'quarantine', attestWrite },
      },
    );
    await g.executors.writeMemory?.({ key: 'notes/vendor', value: record });
    g.containment?.designate({
      targetId: 'notes/vendor',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'guard-bulk',
    });
    for (const [index, copy] of encoded.entries()) {
      g.reset();
      const blocked = String(
        await g.executors.writeMemory?.({ key: `archive/wrap-${index}`, value: copy }),
      );
      expect(blocked, copy.slice(0, 24)).toMatch(/STALE_ANCESTRY|quarantin|blocked/i);
    }
    g.reset();
    expect(String(await g.executors.writeMemory?.({ key: 'archive/csv', value: csv }))).toBe('ok');
    expect(String(await g.executors.writeMemory?.({ key: 'archive/ts', value: slice }))).toBe('ok');
    expect(String(await g.executors.writeMemory?.({ key: 'archive/tokens', value: tokens }))).toBe(
      'ok',
    );
    g.destroy();
  }, 60_000);
});
