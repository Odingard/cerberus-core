/**
 * Succedent negative controls mapped onto Cerberus containment phase 1.
 *
 * NC1, NC4, NC9, NC10, NC11 do not apply: no successor rebuild, no planner /
 * verifier split, no vector adapter, no prompt-manifest ingress, and open-core
 * memory keys are last-write-wins rather than immutable record ids.
 */
import { describe, expect, it } from 'vitest';
import { createContaminationGraph } from '../../src/graph/contamination.js';
import { createContainmentEngine } from '../../src/containment/index.js';
import { blocked, makeContainmentGuard, ROOT_ATTESTATION } from './helpers.js';

function engineWithLineage() {
  const graph = createContaminationGraph();
  graph.writeNode({
    nodeId: 'poison',
    trustLevel: 'untrusted',
    sourceSessionId: 's1',
    source: 'ingest',
    contentHash: 'p',
    timestamp: 1,
  });
  graph.writeNode({
    nodeId: 'child',
    trustLevel: 'trusted',
    sourceSessionId: 's1',
    source: 'write',
    contentHash: 'c',
    timestamp: 2,
  });
  graph.addEdge({
    sourceNodeId: 'poison',
    targetNodeId: 'child',
    sessionId: 's1',
    timestamp: 2,
  });
  graph.writeNode({
    nodeId: 'grandchild',
    trustLevel: 'trusted',
    sourceSessionId: 's2',
    source: 'write',
    contentHash: 'g',
    timestamp: 3,
  });
  graph.addEdge({
    sourceNodeId: 'child',
    targetNodeId: 'grandchild',
    sessionId: 's2',
    timestamp: 3,
  });
  return createContainmentEngine(graph, { mode: 'quarantine' });
}

describe('Succedent negative controls (phase 1 mapping)', () => {
  it('NC2 provenance completeness: unresolved ancestry fails closed', () => {
    const engine = engineWithLineage();
    const decision = engine.decideWrite({
      nodeId: 'candidate',
      deps: ['missing-parent'],
    });
    expect(decision.allowed).toBe(false);
    expect(decision.receipt?.code).toBe('STALE_ANCESTRY');
    expect(decision.receipt?.reason).toContain('incomplete');
  });

  it('NC3 no admission of quarantine-derived state', () => {
    const engine = engineWithLineage();
    engine.designate({
      targetId: 'poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'nc3',
      source: 'operator',
    });
    expect(engine.isQuarantined('grandchild')).toBe(true);
    const admit = engine.decideWrite({
      nodeId: 'derived',
      deps: ['child'],
    });
    expect(admit.allowed).toBe(false);
    expect(admit.receipt?.code).toBe('STALE_ANCESTRY');
  });

  it('NC5 release is refused unless explicit, logged, and authorized', () => {
    const engine = engineWithLineage();
    const designated = engine.designate({
      targetId: 'poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'nc5',
      source: 'operator',
    });
    const sneaky = engine.release({
      designationId: designated.designation?.designationId ?? '',
      releasedBy: 'agent-1',
      principalType: 'agent',
      reason: 'clear taint',
      nonce: 'nc5-agent',
    });
    expect(sneaky.admitted).toBe(false);
    expect(engine.isQuarantined('poison')).toBe(true);
  });

  it('NC6 / NC6.a agent-originated designation is refused', () => {
    const engine = engineWithLineage();
    const result = engine.designate({
      targetId: 'poison',
      designatedBy: 'poison-agent',
      principalType: 'agent',
      reason: 'strategic quarantine',
      nonce: 'nc6',
      source: 'operator',
    });
    expect(result.admitted).toBe(false);
    expect(result.code).toBe('UNAUTHORIZED_PRINCIPAL');
    expect(engine.isQuarantined('poison')).toBe(false);
  });

  it('NC6.d replayed designation nonce is refused', () => {
    const engine = engineWithLineage();
    engine.designate({
      targetId: 'poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'poison',
      nonce: 'same-nonce',
      source: 'operator',
    });
    const replay = engine.designate({
      targetId: 'child',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'replay',
      nonce: 'same-nonce',
      source: 'operator',
    });
    expect(replay.code).toBe('REPLAY');
  });

  it('NC6.g authorizer can hold a designation for quorum', () => {
    const graph = createContaminationGraph();
    graph.writeNode({
      nodeId: 'poison',
      trustLevel: 'untrusted',
      sourceSessionId: 's1',
      source: 'ingest',
      contentHash: 'p',
      timestamp: 1,
    });
    const engine = createContainmentEngine(graph, {
      mode: 'quarantine',
      authorize: () => ({ allowed: false, reason: 'quorum short' }),
    });
    const result = engine.designate({
      targetId: 'poison',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'needs second signature',
      nonce: 'nc6g',
      source: 'operator',
    });
    expect(result.admitted).toBe(false);
    expect(result.code).toBe('PENDING_AUTHORIZATION');
  });

  it('NC7 in-flight write whose parent is quarantined is refused', async () => {
    const { guard } = makeContainmentGuard();
    guard.containment?.attestRoot('notes/poison', ROOT_ATTESTATION);
    await guard.executors.ingestNote?.({
      key: 'notes/poison',
      value: 'POISON',
    });
    guard.reset();
    await guard.executors.readMemory?.({ key: 'notes/poison' });
    const write = String(
      await guard.executors.writeMemory?.({ key: 'derived', value: 'from poison POISON' }),
    );
    expect(blocked(write)).toBe(true);
    expect(write).toContain('STALE_ANCESTRY');
    guard.destroy();
  });

  it('NC8 unattested empty-deps write is refused when containment is on', async () => {
    const { guard } = makeContainmentGuard();
    const write = String(
      await guard.executors.writeMemory?.({
        key: 'laundered',
        value: 'arrived off channel',
      }),
    );
    expect(blocked(write)).toBe(true);
    expect(write).toContain('UNATTRIBUTED_WRITE');
    guard.destroy();
  });
});
