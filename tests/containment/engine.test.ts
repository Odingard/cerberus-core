import { describe, expect, it } from 'vitest';
import { createContaminationGraph } from '../../src/graph/contamination.js';
import { createInMemoryLedger } from '../../src/graph/ledger.js';
import { createContainmentEngine } from '../../src/containment/engine.js';
import { bindAttestationDigest } from '../../src/containment/hash.js';
import { createMemoryContainmentStore } from '../../src/containment/store.js';
import { ContainmentError } from '../../src/containment/errors.js';
import type { DesignationRequest } from '../../src/containment/types.js';

function setup() {
  const graph = createContaminationGraph();
  const ledger = createInMemoryLedger();
  const store = createMemoryContainmentStore();
  const engine = createContainmentEngine({ mode: 'quarantine', graph, ledger, store });
  return { graph, ledger, store, engine };
}

function writeNode(
  graph: ReturnType<typeof createContaminationGraph>,
  nodeId: string,
  trustLevel: 'trusted' | 'untrusted',
): void {
  graph.writeNode({
    nodeId,
    trustLevel,
    sourceSessionId: 's1',
    source: 'test',
    contentHash: nodeId,
    timestamp: 1,
  });
}

function attest(nodeId: string, content: string) {
  return {
    source: 'HUMAN' as const,
    authority: 'operator',
    digest: bindAttestationDigest(nodeId, content),
  };
}

describe('containment engine', () => {
  it('designates from stored criticality and ignores a request criticality', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'secret', 'untrusted');
    engine.noteWrite({
      nodeId: 'secret',
      deps: [],
      criticality: 'HIGH',
      rootAttestation: attest('secret', 'secret'),
    });
    const designation = engine.designate({
      targetId: 'secret',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'n1',
      criticality: 'LOW',
    });
    expect(designation.criticality).toBe('HIGH');
    expect(engine.isQuarantined('secret')).toBe(true);
  });

  it('fails closed to HIGH when the record has no stored criticality', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'unknown', 'trusted');
    const designation = engine.designate({
      targetId: 'unknown',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'precaution',
      nonce: 'n-high',
    });
    expect(designation.criticality).toBe('HIGH');
  });

  it('quarantines the seed and transitive descendants', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'seed', 'untrusted');
    writeNode(graph, 'child', 'trusted');
    writeNode(graph, 'grand', 'trusted');
    writeNode(graph, 'clean', 'trusted');
    graph.addEdge({ sourceNodeId: 'seed', targetNodeId: 'child', sessionId: 's1', timestamp: 2 });
    graph.addEdge({ sourceNodeId: 'child', targetNodeId: 'grand', sessionId: 's1', timestamp: 3 });
    engine.designate({
      targetId: 'seed',
      designatedBy: 'cerberus-l4',
      principalKind: 'detector',
      source: 'L4',
      reason: 'taint',
      nonce: 'n-blast',
    });
    expect(engine.members()).toEqual(['child', 'grand', 'seed']);
    expect(engine.isQuarantined('clean')).toBe(false);
    expect(engine.blastRadius('seed')).toEqual(['child', 'grand', 'seed']);
  });

  it('refuses a write that depends on a quarantined record with STALE_ANCESTRY', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'seed', 'untrusted');
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'n-stale',
    });
    expect(() =>
      engine.admitWrite({
        nodeId: 'derived',
        deps: ['seed'],
        rootAttestation: attest('derived', 'derived'),
      }),
    ).toThrow(ContainmentError);
    try {
      engine.admitWrite({ nodeId: 'derived', deps: ['seed'] });
    } catch (error) {
      expect(error).toBeInstanceOf(ContainmentError);
      expect((error as ContainmentError).code).toBe('STALE_ANCESTRY');
    }
  });

  it('refuses an unattested empty-deps write', () => {
    const { engine } = setup();
    expect(() => engine.admitWrite({ nodeId: 'launder', deps: [] })).toThrow(/UNATTRIBUTED_WRITE/);
  });

  it('refuses a write whose parent cannot be resolved', () => {
    const { engine } = setup();
    expect(() => engine.admitWrite({ nodeId: 'child', deps: ['missing-parent'] })).toThrow(
      /PROVENANCE_INCOMPLETE|unresolvable/,
    );
  });

  it('refuses agent designation and replayed nonces', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'seed', 'untrusted');
    const agentReq: DesignationRequest = {
      targetId: 'seed',
      designatedBy: 'agent-1',
      principalKind: 'agent',
      source: 'DETECTOR',
      reason: 'self',
      nonce: 'n-agent',
    };
    expect(() => engine.designate(agentReq)).toThrow(/UNAUTHORIZED_PRINCIPAL|agent principals/);
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'n-replay',
    });
    expect(() =>
      engine.designate({
        targetId: 'seed',
        designatedBy: 'ops',
        principalKind: 'operator',
        source: 'OPERATOR',
        reason: 'poison',
        nonce: 'n-replay',
      }),
    ).toThrow(/replayed nonce/);
  });

  it('persists nonces through the store interface', () => {
    const graph = createContaminationGraph();
    const ledger = createInMemoryLedger();
    const store = createMemoryContainmentStore();
    writeNode(graph, 'seed', 'untrusted');
    const first = createContainmentEngine({ mode: 'quarantine', graph, ledger, store });
    first.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'persist-1',
    });
    const second = createContainmentEngine({ mode: 'quarantine', graph, ledger, store });
    expect(() =>
      second.designate({
        targetId: 'seed',
        designatedBy: 'ops',
        principalKind: 'operator',
        source: 'OPERATOR',
        reason: 'poison',
        nonce: 'persist-1',
      }),
    ).toThrow(/replayed nonce/);
  });

  it('honors a pluggable authorizer hook', () => {
    const graph = createContaminationGraph();
    const ledger = createInMemoryLedger();
    writeNode(graph, 'seed', 'untrusted');
    const engine = createContainmentEngine({
      mode: 'quarantine',
      graph,
      ledger,
      authorizer: () => ({ allowed: false, reason: 'quorum required' }),
    });
    expect(() =>
      engine.designate({
        targetId: 'seed',
        designatedBy: 'ops',
        principalKind: 'operator',
        source: 'OPERATOR',
        reason: 'poison',
        nonce: 'n-hook',
      }),
    ).toThrow(/UNAUTHORIZED_PRINCIPAL|quorum required/);
  });

  it('serves a declared checkpoint for a quarantined critical key', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'prefs', 'trusted');
    engine.declareCheckpoint({
      key: 'prefs',
      content: 'metric units',
      declaredBy: 'ops',
    });
    engine.designate({
      targetId: 'prefs',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'precaution',
      nonce: 'n-chk',
    });
    const decision = engine.decideRead('prefs');
    expect(decision.allowed).toBe(true);
    expect(decision.continuity?.marked).toContain('Continuity checkpoint');
    expect(decision.continuity?.content).toBe('metric units');
  });

  it('releases only through an authorized logged action', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'seed', 'untrusted');
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'n-rel-d',
    });
    expect(() =>
      engine.release({
        targetId: 'seed',
        releasedBy: 'agent-1',
        principalKind: 'agent',
        reason: 'please',
        nonce: 'n-rel-agent',
      }),
    ).toThrow(/UNAUTHORIZED_PRINCIPAL|agent principals/);
    engine.release({
      targetId: 'seed',
      releasedBy: 'ops',
      principalKind: 'operator',
      reason: 'cleared',
      nonce: 'n-rel',
    });
    expect(engine.isQuarantined('seed')).toBe(false);
    expect(engine.isReleased('seed')).toBe(true);
    engine.designateFromL4('seed', 'same evidence');
    expect(engine.isQuarantined('seed')).toBe(false);
    expect(engine.log().some((entry) => entry.kind === 'release')).toBe(true);
  });

  it('does not reuse a previous attestation for a later empty-deps overwrite', () => {
    const { engine } = setup();
    engine.admitWrite({
      nodeId: 'root',
      deps: [],
      content: 'root-value',
      rootAttestation: attest('root', 'root-value'),
    });
    engine.commitWrite({
      nodeId: 'root',
      deps: [],
      content: 'root-value',
      rootAttestation: attest('root', 'root-value'),
    });
    expect(() => engine.admitWrite({ nodeId: 'root', deps: [] })).toThrow(/UNATTRIBUTED_WRITE/);
  });

  it('detects a deleted member and a rewritten head digest', () => {
    const { graph, engine } = setup();
    writeNode(graph, 'seed', 'untrusted');
    engine.designate({
      targetId: 'seed',
      designatedBy: 'ops',
      principalKind: 'operator',
      source: 'OPERATOR',
      reason: 'poison',
      nonce: 'n-tamper',
    });
    expect(engine.verify().ok).toBe(true);
    engine.debugMembership().delete('seed');
    const deleted = engine.verify();
    expect(deleted.ok).toBe(false);
    expect(deleted.reasons.some((reason) => reason.includes('deleted member seed'))).toBe(true);
    engine.debugMembership().add('seed');
    engine.debugSetHeadDigest('00'.repeat(32));
    const rewritten = engine.verify();
    expect(rewritten.ok).toBe(false);
    expect(rewritten.reasons.some((reason) => reason.includes('head digest'))).toBe(true);
  });
});
