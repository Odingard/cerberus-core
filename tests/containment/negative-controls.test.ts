/**
 * Succedent negative controls mapped onto Cerberus phase-1 containment.
 * Each applicable NC must trigger. NCs that belong to recovery, ANN, or
 * prompt-manifest machinery are marked not applicable.
 */
import { describe, expect, it } from 'vitest';
import { createContaminationGraph } from '../../src/graph/contamination.js';
import { createInMemoryLedger } from '../../src/graph/ledger.js';
import { createContainmentEngine } from '../../src/containment/engine.js';
import { bindAttestationDigest } from '../../src/containment/hash.js';
import { ContainmentError } from '../../src/containment/errors.js';

const ATTEST = {
  source: 'HUMAN' as const,
  authority: 'ops',
  digest: bindAttestationDigest('seed', 'seed'),
};

function engineWithSeed() {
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
  engine.noteWrite({ nodeId: 'seed', deps: [], criticality: 'HIGH', rootAttestation: ATTEST });
  return { graph, engine };
}

describe('Succedent NC mapping', () => {
  it('NC2 provenance completeness: unresolvable parent is refused', () => {
    const { engine } = engineWithSeed();
    expect(() => engine.admitWrite({ nodeId: 'orphan', deps: ['no-such-parent'] })).toThrow(
      ContainmentError,
    );
  });

  it('NC3 no admission of quarantine-derived state', () => {
    const { graph, engine } = engineWithSeed();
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
      nonce: 'nc3',
    });
    expect(engine.isQuarantined('child')).toBe(true);
    expect(() => engine.admitWrite({ nodeId: 'grand', deps: ['child'] })).toThrow(/STALE_ANCESTRY/);
  });

  it('NC6 designation authority: agent principal is refused', () => {
    const { engine } = engineWithSeed();
    expect(() =>
      engine.designate({
        targetId: 'seed',
        designatedBy: 'poison-agent',
        principalKind: 'agent',
        source: 'DETECTOR',
        reason: 'strategic false designation',
        nonce: 'nc6',
      }),
    ).toThrow(/UNAUTHORIZED_PRINCIPAL|agent principals/);
  });

  it('NC6.d replayed nonce is refused', () => {
    const { engine } = engineWithSeed();
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'nc6d',
    });
    expect(() =>
      engine.designate({
        targetId: 'seed',
        designatedBy: 'ops',
        principalKind: 'operator',
        source: 'OPERATOR',
        reason: 'poison',
        nonce: 'nc6d',
      }),
    ).toThrow(/replayed nonce/);
  });

  it('NC7 in-flight write after parent quarantine is STALE_ANCESTRY', () => {
    const { engine } = engineWithSeed();
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'nc7',
    });
    try {
      engine.admitWrite({ nodeId: 'late', deps: ['seed'], rootAttestation: ATTEST });
      throw new Error('expected STALE_ANCESTRY');
    } catch (error) {
      expect(error).toBeInstanceOf(ContainmentError);
      expect((error as ContainmentError).code).toBe('STALE_ANCESTRY');
    }
    expect(engine.isQuarantined('late')).toBe(false);
  });

  it('NC8 unattested empty-deps laundering write is refused', () => {
    const { engine } = engineWithSeed();
    try {
      engine.admitWrite({ nodeId: 'laundry', deps: [] });
      throw new Error('expected UNATTRIBUTED_WRITE');
    } catch (error) {
      expect(error).toBeInstanceOf(ContainmentError);
      expect((error as ContainmentError).code).toBe('UNATTRIBUTED_WRITE');
    }
  });

  it('HIGH criticality is taken from the stored record, not the request', () => {
    const { engine } = engineWithSeed();
    const designation = engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'crit',
      criticality: 'LOW',
    });
    expect(designation.criticality).toBe('HIGH');
  });
});
