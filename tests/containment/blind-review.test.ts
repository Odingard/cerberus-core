import { describe, expect, it } from 'vitest';
import { guard } from '../../src/middleware/wrap.js';
import {
  createMemoryProvenanceTracker,
  guardLangGraphStore,
  guardMemoryStore,
  type GuardableKVStore,
  type GuardableLangGraphStore,
  type LangGraphStoreItem,
} from '../../src/adapters/memory-store.js';
import { createContaminationGraph } from '../../src/graph/contamination.js';
import { createInMemoryLedger } from '../../src/graph/ledger.js';
import { createContainmentEngine } from '../../src/containment/engine.js';
import { bindAttestationDigest } from '../../src/containment/hash.js';
import { ContainmentError } from '../../src/containment/errors.js';
import { declareToolPolicy, hostAttestedIdentity } from '../../src/policy/declare.js';
import { createMemoryLimitStore } from '../../src/policy/limits.js';
import type { MemoryToolConfig } from '../../src/layers/l4-memory.js';

const attestWrite = (nodeId: string, content: string) => ({
  source: 'ADAPTER' as const,
  authority: 'review',
  digest: bindAttestationDigest(nodeId, content),
});

class ReviewStore implements GuardableKVStore {
  readonly data = new Map<string, string>();
  get(key: string): Promise<string | undefined> {
    return Promise.resolve(this.data.get(key));
  }
  put(key: string, value: unknown): Promise<void> {
    this.data.set(key, String(value));
    return Promise.resolve();
  }
  mget(keys: string[]): Promise<Array<string | undefined>> {
    return Promise.resolve(keys.map((key) => this.data.get(key)));
  }
  list(): Promise<Array<{ key: string; value: string }>> {
    return Promise.resolve([...this.data.entries()].map(([key, value]) => ({ key, value })));
  }
}

function tracker() {
  return createMemoryProvenanceTracker({
    defaultTrustLevel: 'trusted',
    containment: { mode: 'quarantine', attestWrite },
  });
}

describe('blind review containment holes', () => {
  it('1. host attestation cannot launder poison across checkpoint', async () => {
    const t = tracker();
    const store = guardMemoryStore(new ReviewStore(), t, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    await store.put('notes/vendor', 'POISON_VENDOR_TEXT');
    t.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    t.checkpoint();
    await expect(store.put('notes/laundry', 'POISON_VENDOR_TEXT')).rejects.toMatchObject({
      code: 'STALE_ANCESTRY',
    });
    t.reset();
    await expect(store.get('notes/laundry')).resolves.toBeUndefined();
    expect(t.containment?.members()).toEqual(['notes/vendor']);
    t.destroy();
  });

  it('1b. compact JSON after a quarantined read is refused at threshold 0.5', async () => {
    const t = createMemoryProvenanceTracker({
      defaultTrustLevel: 'trusted',
      gate: { threshold: 0.5 },
      containment: { mode: 'quarantine', attestWrite },
    });
    const store = guardMemoryStore(new ReviewStore(), t, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    await store.put('notes/vendor', 'vendor alpha note preferred contact window');
    t.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    t.checkpoint();
    await expect(
      store.put('notes/laundry', JSON.stringify({ status: 'ok', count: 3 })),
    ).rejects.toBeInstanceOf(ContainmentError);
    t.destroy();
  });

  it('1c. NC8 refuses an unbound host-wide digest', () => {
    const graph = createContaminationGraph();
    const ledger = createInMemoryLedger();
    const engine = createContainmentEngine({ mode: 'quarantine', graph, ledger });
    expect(() =>
      engine.admitWrite({
        nodeId: 'laundry',
        deps: [],
        content: 'poison',
        rootAttestation: { source: 'ADAPTER', authority: 'host', digest: '0'.repeat(64) },
      }),
    ).toThrow(/UNATTRIBUTED_WRITE/);
  });

  it('2. mget and list withhold quarantined values', async () => {
    const t = tracker();
    const store = guardMemoryStore(new ReviewStore(), t, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    await store.put('prefs', 'metric');
    await store.put('notes/vendor', 'POISON');
    t.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    const listed = await store.list();
    expect(listed.map((row) => row.key)).toEqual(['prefs']);
    await expect(store.mget(['prefs', 'notes/vendor'])).rejects.toBeInstanceOf(ContainmentError);
    t.destroy();
  });

  it('3. LangGraph batch does not return quarantined poison', async () => {
    const items = new Map<string, LangGraphStoreItem>();
    const raw: GuardableLangGraphStore & {
      batch: (ops: unknown[]) => Promise<unknown[]>;
    } = {
      get(namespace, key) {
        return Promise.resolve(items.get([...namespace, key].join('/')) ?? null);
      },
      put(namespace, key, value) {
        items.set([...namespace, key].join('/'), { namespace, key, value });
        return Promise.resolve();
      },
      batch(ops) {
        return Promise.resolve(ops);
      },
    };
    const t = tracker();
    const store = guardLangGraphStore(raw, t);
    t.write('notes/poison', 'POISON', {
      trustLevel: 'untrusted',
      source: 'ingest',
      rootAttestation: attestWrite('notes/poison', 'POISON'),
    });
    await raw.put(['notes'], 'poison', { text: 'POISON' });
    t.reset();
    await expect(store.get(['notes'], 'poison')).rejects.toBeInstanceOf(ContainmentError);
    await expect(store.batch([{ namespace: ['notes'], key: 'poison' }])).rejects.toBeInstanceOf(
      ContainmentError,
    );
    t.destroy();
  });

  it('4. releasing a descendant does not unquarantine it while the seed stays quarantined', () => {
    const graph = createContaminationGraph();
    const ledger = createInMemoryLedger();
    const engine = createContainmentEngine({ mode: 'quarantine', graph, ledger });
    graph.writeNode({
      nodeId: 'seed',
      trustLevel: 'untrusted',
      sourceSessionId: 's0',
      source: 'ingest',
      contentHash: 'seed',
      timestamp: 1,
    });
    graph.writeNode({
      nodeId: 'child',
      trustLevel: 'trusted',
      sourceSessionId: 's1',
      source: 'write',
      contentHash: 'child',
      timestamp: 2,
    });
    graph.addEdge({ sourceNodeId: 'seed', targetNodeId: 'child', sessionId: 's1', timestamp: 2 });
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'rel-seed',
    });
    engine.release({
      targetId: 'child',
      releasedBy: 'ops',
      principalKind: 'operator',
      reason: 'partial',
      nonce: 'rel-child',
    });
    expect(engine.isQuarantined('seed')).toBe(true);
    expect(engine.decideRead('child').allowed).toBe(false);
  });

  it('5. substitute continuity returns the marked substitute value', async () => {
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
    await g.executors.writeMemory?.({ key: 'profile/bio-backup', value: 'clean backup bio' });
    await g.executors.writeMemory?.({ key: 'profile/bio', value: 'live bio' });
    g.containment?.declareSubstitute({
      key: 'profile/bio',
      substituteKey: 'profile/bio-backup',
      declaredBy: 'ops',
    });
    g.containment?.designate({
      targetId: 'profile/bio',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'hold',
      nonce: 'sub-1',
    });
    const served = String(await g.executors.readMemory?.({ key: 'profile/bio' }));
    expect(served).toContain('Continuity substitute');
    expect(served).toContain('clean backup bio');
    g.containment?.designate({
      targetId: 'profile/bio-backup',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'backup also held',
      nonce: 'sub-2',
    });
    const refused = String(await g.executors.readMemory?.({ key: 'profile/bio' }));
    expect(refused).toMatch(/quarantined|blocked/i);
    g.destroy();
  });

  it('7. values, entries, and scan withhold quarantined rows in every return shape', async () => {
    const poison = 'POISON_SCAN_TEXT';
    class ShapeStore implements GuardableKVStore {
      readonly data = new Map<string, string>();
      constructor(
        private readonly scanShape: 'strings' | 'records' | 'tuples' | 'async',
        private readonly iterate = false,
      ) {}
      get(key: string): Promise<string | undefined> {
        return Promise.resolve(this.data.get(key));
      }
      put(key: string, value: unknown): Promise<void> {
        this.data.set(key, String(value));
        return Promise.resolve();
      }
      keys(): Promise<string[]> {
        return Promise.resolve([...this.data.keys()]);
      }
      values(): unknown {
        const rows = [...this.data.values()];
        if (!this.iterate) {
          return Promise.resolve(rows);
        }
        return {
          async *[Symbol.asyncIterator]() {
            await Promise.resolve();
            for (const row of rows) {
              yield row;
            }
          },
        };
      }
      entries(): unknown {
        const rows = [...this.data.entries()];
        if (!this.iterate) {
          return Promise.resolve(rows);
        }
        return {
          async *[Symbol.asyncIterator]() {
            await Promise.resolve();
            for (const row of rows) {
              yield row;
            }
          },
        };
      }
      scan(): unknown {
        if (this.scanShape === 'strings') {
          return Promise.resolve([...this.data.keys()]);
        }
        if (this.scanShape === 'records') {
          return Promise.resolve([...this.data.entries()].map(([key, value]) => ({ key, value })));
        }
        if (this.scanShape === 'tuples') {
          return Promise.resolve([...this.data.entries()]);
        }
        const rows = [...this.data.entries()];
        return {
          async *[Symbol.asyncIterator]() {
            await Promise.resolve();
            for (const row of rows) {
              yield row;
            }
          },
        };
      }
      dump(): string[] {
        return [...this.data.values()];
      }
    }

    const collect = async (result: unknown): Promise<unknown[]> => {
      if (Array.isArray(result)) {
        const rows: unknown[] = [];
        for (const row of result) {
          rows.push(row);
        }
        return rows;
      }
      if (result !== null && typeof result === 'object' && Symbol.asyncIterator in result) {
        const rows: unknown[] = [];
        for await (const row of result as AsyncIterable<unknown>) {
          rows.push(row);
        }
        return rows;
      }
      throw new Error('unexpected enumeration result');
    };

    const visibleText = (rows: unknown[]): string => JSON.stringify(rows);

    for (const shape of ['strings', 'records', 'tuples', 'async'] as const) {
      for (const iterate of [false, true]) {
        const t = tracker();
        const raw = new ShapeStore(shape, iterate);
        const store = guardMemoryStore(raw, t, {
          writeOptions: (key) =>
            key.startsWith('notes/')
              ? { trustLevel: 'untrusted', source: 'ingest' }
              : { trustLevel: 'trusted', source: 'memory' },
        });
        await store.put('prefs', 'metric');
        await store.put('notes/vendor', poison);
        t.reset();
        await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);

        const values = await collect(await store.values());
        expect(visibleText(values)).not.toContain(poison);
        expect(values).toContain('metric');

        const entries = await collect(await store.entries());
        expect(visibleText(entries)).not.toContain(poison);
        expect(visibleText(entries)).toContain('prefs');

        const scanned = await collect(await store.scan());
        expect(visibleText(scanned)).not.toContain(poison);
        expect(visibleText(scanned)).toContain('prefs');

        expect(() => store.dump()).toThrow(ContainmentError);
        t.destroy();
      }
    }
  });

  it('8. reset does not re-admit encoded copies of quarantined content', async () => {
    const t = tracker();
    const store = guardMemoryStore(new ReviewStore(), t, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    const poison = 'POISON VENDOR TEXT';
    await store.put('notes/vendor', poison);
    t.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    expect(t.containment?.members()).toEqual(['notes/vendor']);

    const copies = [
      Buffer.from(poison, 'utf8').toString('base64'),
      Buffer.from(poison, 'utf8').toString('hex'),
      JSON.stringify(poison),
      poison.toLowerCase(),
      [...poison].reverse().join(''),
      encodeURIComponent(poison),
    ];
    for (const [index, copy] of copies.entries()) {
      t.reset();
      expect(t.containment?.members()).toEqual(['notes/vendor']);
      await expect(store.put(`notes/copy-${String(index)}`, copy)).rejects.toMatchObject({
        code: 'STALE_ANCESTRY',
      });
    }
    t.reset();
    await store.put('prefs', 'metric units');
    await expect(store.get('prefs')).resolves.toBe('metric units');
    t.destroy();
  });

  it('9. array data properties do not leak quarantined values', async () => {
    const poison = 'POISON_SCAN_TEXT_MARKER';
    class DataStore implements GuardableKVStore {
      readonly data = new Map<string, string>();
      values: string[] = [];
      entries: Array<[string, string]> = [];
      list: Array<{ key: string; value: string }> = [];
      scan: string[] = [];
      get(key: string): Promise<string | undefined> {
        return Promise.resolve(this.data.get(key));
      }
      put(key: string, value: unknown): Promise<void> {
        const text = String(value);
        this.data.set(key, text);
        this.values = [...this.data.values()];
        this.entries = [...this.data.entries()];
        this.list = this.entries.map(([entryKey, entryValue]) => ({
          key: entryKey,
          value: entryValue,
        }));
        this.scan = [...this.data.values()];
        return Promise.resolve();
      }
    }
    const t = tracker();
    const raw = new DataStore();
    const store = guardMemoryStore(raw, t, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    await store.put('prefs', 'metric');
    await store.put('notes/vendor', poison);
    t.reset();
    await expect(store.get('notes/vendor')).rejects.toBeInstanceOf(ContainmentError);
    expect(JSON.stringify(store.values)).not.toContain(poison);
    expect(JSON.stringify(store.entries)).not.toContain(poison);
    expect(JSON.stringify(store.list)).not.toContain(poison);
    expect(JSON.stringify(store.scan)).not.toContain(poison);
    expect(store.values).toContain('metric');
    t.destroy();
  });

  it('6. containment without memory tracking throws', () => {
    expect(() =>
      guard(
        { readMemory: () => Promise.resolve('x') },
        { alertMode: 'interrupt', memoryTracking: false },
        [],
        {
          memoryTools: [{ toolName: 'readMemory', operation: 'read' }],
          containment: { mode: 'quarantine', attestWrite },
        },
      ),
    ).toThrow(/containment requires memoryTracking/);
  });
});
