import { describe, expect, it } from 'vitest';
import {
  createMemoryProvenanceTracker,
  guardLangGraphStore,
  guardMemoryStore,
  type GuardableKVStore,
  type GuardableLangGraphStore,
  type LangGraphStoreItem,
} from '../../src/adapters/memory-store.js';
import { ContainmentError } from '../../src/containment/errors.js';
import { bindAttestationDigest } from '../../src/containment/hash.js';

const attestWrite = (nodeId: string, content: string) => ({
  source: 'ADAPTER' as const,
  authority: 'test',
  digest: bindAttestationDigest(nodeId, content),
});

class MapStore implements GuardableKVStore {
  readonly data = new Map<string, string>();
  get(key: string): Promise<string | undefined> {
    return Promise.resolve(this.data.get(key));
  }
  put(key: string, value: unknown): Promise<void> {
    this.data.set(key, String(value));
    return Promise.resolve();
  }
}

describe('containment review regressions', () => {
  it('keeps a released record readable on the next tainted read', async () => {
    const tracker = createMemoryProvenanceTracker({
      defaultTrustLevel: 'trusted',
      containment: { mode: 'quarantine', attestWrite },
    });
    const store = guardMemoryStore(new MapStore(), tracker, {
      writeOptions: (key) =>
        key.startsWith('notes/')
          ? { trustLevel: 'untrusted', source: 'ingest' }
          : { trustLevel: 'trusted', source: 'memory' },
    });
    await store.put('notes/poison', 'POISON');
    tracker.reset();
    await expect(store.get('notes/poison')).rejects.toBeInstanceOf(ContainmentError);
    tracker.containment?.release({
      targetId: 'notes/poison',
      releasedBy: 'ops',
      principalKind: 'operator',
      reason: 'reviewed',
      nonce: 'rel-1',
    });
    await expect(store.get('notes/poison')).resolves.toBe('POISON');
    tracker.destroy();
  });

  it('filters a newly quarantined LangGraph search hit and returns clean matches', async () => {
    const items = new Map<string, LangGraphStoreItem>();
    const raw: GuardableLangGraphStore = {
      get(namespace, key) {
        return Promise.resolve(items.get([...namespace, key].join('/')) ?? null);
      },
      put(namespace, key, value) {
        items.set([...namespace, key].join('/'), { namespace, key, value });
        return Promise.resolve();
      },
      search() {
        return Promise.resolve([...items.values()]);
      },
    };
    const tracker = createMemoryProvenanceTracker({
      defaultTrustLevel: 'trusted',
      containment: { mode: 'quarantine', attestWrite },
    });
    const store = guardLangGraphStore(raw, tracker);
    tracker.write('notes/poison', 'POISON', {
      trustLevel: 'untrusted',
      source: 'ingest',
      rootAttestation: {
        source: 'ADAPTER',
        authority: 'test',
        digest: bindAttestationDigest('notes/poison', 'POISON'),
      },
    });
    await raw.put(['notes'], 'poison', { text: 'POISON' });
    await store.put(['prefs'], 'user', { units: 'metric' });
    tracker.reset();
    const hits = await store.search?.(['']);
    const keys = (hits ?? []).map((item) => item.key);
    expect(keys).toContain('user');
    expect(keys).not.toContain('poison');
    tracker.destroy();
  });
});
