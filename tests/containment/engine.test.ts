import { describe, expect, it } from 'vitest';
import { createContaminationGraph } from '../../src/graph/contamination.js';
import {
  createContainmentEngine,
  createMemoryContainmentStore,
} from '../../src/containment/index.js';
import type { ContainmentSnapshot } from '../../src/containment/types.js';

function seedGraph(): ReturnType<typeof createContaminationGraph> {
  const graph = createContaminationGraph();
  graph.writeNode({
    nodeId: 'notes/poison',
    trustLevel: 'untrusted',
    sourceSessionId: 's1',
    source: 'ingest',
    contentHash: 'a',
    timestamp: 1,
  });
  graph.writeNode({
    nodeId: 'summary/day-1',
    trustLevel: 'trusted',
    sourceSessionId: 's1',
    source: 'write',
    contentHash: 'b',
    timestamp: 2,
  });
  graph.addEdge({
    sourceNodeId: 'notes/poison',
    targetNodeId: 'summary/day-1',
    sessionId: 's1',
    timestamp: 2,
  });
  graph.writeNode({
    nodeId: 'prefs/user',
    trustLevel: 'trusted',
    sourceSessionId: 's1',
    source: 'write',
    contentHash: 'c',
    timestamp: 1,
  });
  return graph;
}

describe('containment engine', () => {
  it('designates a seed, seals descendants, and ignores request criticality', () => {
    const graph = seedGraph();
    const engine = createContainmentEngine(graph, { mode: 'quarantine' });
    engine.recordCriticality('notes/poison', 'low');
    const result = engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'confirmed poison',
      nonce: 'n1',
      source: 'operator',
      criticality: 'high',
    });
    expect(result.admitted).toBe(true);
    expect(result.designation?.criticality).toBe('low');
    expect(engine.isQuarantined('notes/poison')).toBe(true);
    expect(engine.isQuarantined('summary/day-1')).toBe(true);
    expect(engine.isQuarantined('prefs/user')).toBe(false);
    expect(engine.blastRadius('notes/poison')).toEqual(['notes/poison', 'summary/day-1']);
  });

  it('fails closed to high criticality when the stored record has none', () => {
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine' });
    const result = engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'unknown criticality',
      nonce: 'n-high',
      source: 'operator',
      criticality: 'low',
    });
    expect(result.designation?.criticality).toBe('high');
  });

  it('refuses replayed nonces and persisted ids', () => {
    const store = createMemoryContainmentStore();
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine', store });
    const first = engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'replay-me',
      source: 'operator',
      id: 'dsg-1',
    });
    expect(first.admitted).toBe(true);
    const replay = engine.designate({
      targetId: 'prefs/user',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'again',
      nonce: 'replay-me',
      source: 'operator',
    });
    expect(replay.admitted).toBe(false);
    expect(replay.code).toBe('REPLAY');

    const restored = createContainmentEngine(seedGraph(), { mode: 'quarantine', store });
    const replayAfterReload = restored.designate({
      targetId: 'prefs/user',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'again',
      nonce: 'replay-me',
      source: 'operator',
    });
    expect(replayAfterReload.code).toBe('REPLAY');
  });

  it('refuses agent principals and honors an authorizer hook', () => {
    const engine = createContainmentEngine(seedGraph(), {
      mode: 'quarantine',
      authorize: (request) =>
        request.principalId === ' quorum-needed'
          ? { allowed: false, reason: 'quorum short' }
          : request.principalId === 'enterprise',
    });
    const agent = engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'agent-1',
      principalType: 'agent',
      reason: 'strategic false designation',
      nonce: 'agent-n',
      source: 'operator',
    });
    expect(agent.admitted).toBe(false);
    expect(agent.code).toBe('UNAUTHORIZED_PRINCIPAL');

    const denied = engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'stranger',
      principalType: 'operator',
      reason: 'no',
      nonce: 'deny-n',
      source: 'operator',
    });
    expect(denied.admitted).toBe(false);
  });

  it('refuses writes that depend on quarantined ancestry with STALE_ANCESTRY', () => {
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine' });
    engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'n2',
      source: 'operator',
    });
    const decision = engine.decideWrite({
      nodeId: 'laundry/rewrite',
      deps: ['notes/poison'],
    });
    expect(decision.allowed).toBe(false);
    expect(decision.receipt?.code).toBe('STALE_ANCESTRY');
  });

  it('refuses unattested empty-deps writes and admits attested roots', () => {
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine' });
    expect(engine.decideWrite({ nodeId: 'fresh', deps: [] }).receipt?.code).toBe(
      'UNATTRIBUTED_WRITE',
    );
    expect(
      engine.decideWrite({
        nodeId: 'fresh',
        deps: [],
        rootAttestation: { source: 'HUMAN', authority: 'ops', digest: 'abc' },
      }).allowed,
    ).toBe(true);
  });

  it('serves a pre-declared checkpoint for a quarantined critical key', () => {
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine' });
    engine.declareCheckpoint({
      key: 'prefs/user',
      value: 'metric units',
      declaredBy: 'ops',
    });
    engine.designate({
      targetId: 'prefs/user',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'prefs poisoned',
      nonce: 'n3',
      source: 'operator',
    });
    const read = engine.decideRead('prefs/user');
    expect(read.allowed).toBe(true);
    expect(read.continuity).toBe('checkpoint');
    expect(read.continuityValue).toBe('metric units');
    expect(read.receipt?.designationId).toBeTruthy();
  });

  it('releases only through an explicit authorized logged action', () => {
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine' });
    const designated = engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'n4',
      source: 'operator',
    });
    const denied = engine.release({
      designationId: designated.designation?.designationId ?? '',
      releasedBy: 'agent-1',
      principalType: 'agent',
      reason: 'please',
      nonce: 'rel-agent',
    });
    expect(denied.admitted).toBe(false);
    expect(engine.isQuarantined('notes/poison')).toBe(true);

    const released = engine.release({
      designationId: designated.designation?.designationId ?? '',
      releasedBy: 'ops',
      principalType: 'operator',
      reason: 'false positive',
      nonce: 'rel-ops',
    });
    expect(released.admitted).toBe(true);
    expect(engine.isQuarantined('notes/poison')).toBe(false);
    expect(engine.verify().healthy).toBe(true);
  });

  it('detects a deleted member and a rewritten head digest', () => {
    const store = createMemoryContainmentStore();
    const engine = createContainmentEngine(seedGraph(), { mode: 'quarantine', store });
    engine.designate({
      targetId: 'notes/poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'n5',
      source: 'operator',
    });
    expect(engine.health().healthy).toBe(true);

    const snapshot = store.load();
    expect(snapshot).toBeDefined();
    if (snapshot === undefined) {
      return;
    }
    const tamperedMembers: ContainmentSnapshot = {
      ...snapshot,
      members: snapshot.members.filter((id) => id !== 'summary/day-1'),
    };
    store.save(tamperedMembers);
    const memberHealth = engine.health();
    expect(memberHealth.healthy).toBe(false);
    expect(memberHealth.reasons.some((reason) => reason.includes('membership'))).toBe(true);

    store.save({ ...snapshot, headDigest: 'f'.repeat(64) });
    const digestHealth = engine.health();
    expect(digestHealth.healthy).toBe(false);
    expect(digestHealth.reasons.some((reason) => reason.includes('digest'))).toBe(true);
  });
});
