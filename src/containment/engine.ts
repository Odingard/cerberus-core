/**
 * Opt-in memory containment engine (phase 1).
 *
 * Designation seals seed ∪ descendants in a hash-chained log. Later writes
 * whose observed deps intersect the quarantine set are refused with
 * STALE_ANCESTRY and never admitted. Reads of quarantined records are
 * refused with a receipt, or served from a last-clean checkpoint declared
 * before the incident.
 */

import { createHash, randomBytes } from 'node:crypto';
import type { ContaminationGraph } from '../graph/contamination.js';
import { createMemoryContainmentStore } from './store.js';
import type {
  ContainmentActionResult,
  ContainmentAuthorization,
  ContainmentAuthorizer,
  ContainmentEngine,
  ContainmentHealth,
  ContainmentReadDecision,
  ContainmentReceipt,
  ContainmentSnapshot,
  ContainmentStatusCode,
  ContainmentStore,
  ContainmentWriteDecision,
  ContinuityRecord,
  Designation,
  DesignationRequest,
  MemoryContainmentConfig,
  QuarantineLogEntry,
  QuarantineLogKind,
  RecordCriticality,
  ReleaseRequest,
  RootAttestation,
} from './types.js';

const GENESIS = '0'.repeat(64);

/** Create a containment engine bound to a contamination graph. */
export function createContainmentEngine(
  graph: ContaminationGraph,
  config: MemoryContainmentConfig,
): ContainmentEngine {
  const store: ContainmentStore = config.store ?? createMemoryContainmentStore();
  const now = config.now ?? Date.now;
  const loaded = store.load();

  const log: QuarantineLogEntry[] = loaded ? [...loaded.log] : [];
  let headDigest = loaded?.headDigest ?? GENESIS;
  const usedNonces = new Set<string>(loaded?.usedNonces ?? []);
  const designationIds = new Set<string>(loaded?.designationIds ?? []);
  const members = new Set<string>(loaded?.members ?? []);
  const designations = new Map<string, Designation>(
    (loaded?.designations ?? []).map((row) => [row.designationId, row]),
  );
  const released = new Set<string>(loaded?.releasedDesignationIds ?? []);
  const criticality = new Map<string, RecordCriticality>(Object.entries(loaded?.criticality ?? {}));
  const checkpoints = new Map<string, ContinuityRecord>(Object.entries(loaded?.checkpoints ?? {}));
  const rootAttestations = new Map<string, RootAttestation>();
  const substitutes = new Map<string, ContinuityRecord>(Object.entries(loaded?.substitutes ?? {}));
  const memberDesignations = new Map<string, Set<string>>();

  const persist = (): void => {
    store.save(snapshot());
  };

  const snapshot = (): ContainmentSnapshot => ({
    log: log.map((entry) => ({ ...entry })),
    headDigest,
    usedNonces: [...usedNonces].sort(),
    designationIds: [...designationIds].sort(),
    members: [...members].sort(),
    designations: [...designations.values()],
    releasedDesignationIds: [...released].sort(),
    criticality: Object.fromEntries(criticality),
    checkpoints: Object.fromEntries(checkpoints),
    substitutes: Object.fromEntries(substitutes),
  });

  const append = (kind: QuarantineLogKind, payload: unknown): void => {
    const seq = log.length;
    const body = canonical({ seq, kind, payload, prevDigest: headDigest });
    const digest = sha256(body);
    log.push({
      seq,
      kind,
      payload: canonical(payload),
      prevDigest: headDigest,
      digest,
    });
    headDigest = digest;
  };

  const resolveCriticality = (nodeId: string): RecordCriticality => {
    const hooked = config.criticalityOf?.(nodeId);
    if (hooked === 'high' || hooked === 'low') {
      return hooked;
    }
    const stored = criticality.get(nodeId);
    if (stored === 'high' || stored === 'low') {
      return stored;
    }
    return 'high';
  };

  const authorize = (
    kind: 'designate' | 'release',
    principalType: DesignationRequest['principalType'],
    principalId: string,
    targetId: string,
    nonce: string,
    reason: string,
  ): ContainmentAuthorization => {
    if (principalType === 'agent') {
      return { allowed: false, reason: 'agent principals cannot designate or release' };
    }
    if (principalId.trim() === '') {
      return { allowed: false, reason: 'principal id is required' };
    }
    const request = {
      kind,
      principalType,
      principalId,
      targetId,
      criticality: resolveCriticality(targetId),
      nonce,
      reason,
    };
    if (config.authorize === undefined) {
      return { allowed: true };
    }
    return normalizeAuth(config.authorize(request));
  };

  const receipt = (
    recordId: string,
    reason: string,
    designationId: string,
    code: ContainmentStatusCode,
    extra?: {
      readonly continuity?: ContainmentReceipt['continuity'];
      readonly suppliedId?: string;
    },
  ): ContainmentReceipt => ({
    recordId,
    reason,
    designationId,
    code,
    timestamp: now(),
    ...(extra?.continuity !== undefined ? { continuity: extra.continuity } : {}),
    ...(extra?.suppliedId !== undefined ? { suppliedId: extra.suppliedId } : {}),
  });

  const refuseAction = (
    targetId: string,
    code: ContainmentStatusCode,
    reason: string,
  ): ContainmentActionResult => ({
    admitted: false,
    code,
    reason,
    receipt: receipt(targetId, reason, '', code),
  });

  const designationFor = (nodeId: string): string => {
    const ids = memberDesignations.get(nodeId);
    if (ids !== undefined) {
      for (const id of ids) {
        if (!released.has(id)) {
          return id;
        }
      }
    }
    for (const designation of designations.values()) {
      if (!released.has(designation.designationId) && members.has(nodeId)) {
        return designation.designationId;
      }
    }
    return '';
  };

  const recomputeMembers = (): Set<string> => replayMembers(log, released);

  const blastRadius = (seedId: string): readonly string[] => {
    const ids = new Set<string>([seedId]);
    for (const node of graph.getDescendants(seedId)) {
      ids.add(node.nodeId);
    }
    return [...ids].sort();
  };

  const cover = (designationId: string, nodeIds: readonly string[]): string[] => {
    const added: string[] = [];
    for (const nodeId of nodeIds) {
      if (!members.has(nodeId)) {
        members.add(nodeId);
        added.push(nodeId);
      }
      const owners = memberDesignations.get(nodeId) ?? new Set<string>();
      owners.add(designationId);
      memberDesignations.set(nodeId, owners);
    }
    return added.sort();
  };

  const designate = (request: DesignationRequest): ContainmentActionResult => {
    const timestamp = request.timestamp ?? now();
    if (request.nonce.trim() === '') {
      return refuseAction(request.targetId, 'UNAUTHORIZED_PRINCIPAL', 'nonce is required');
    }
    if (
      usedNonces.has(request.nonce) ||
      (request.id !== undefined && designationIds.has(request.id))
    ) {
      return refuseAction(request.targetId, 'REPLAY', 'designation nonce or id was already used');
    }
    const auth = authorize(
      'designate',
      request.principalType,
      request.designatedBy,
      request.targetId,
      request.nonce,
      request.reason,
    );
    if (!auth.allowed) {
      return refuseAction(
        request.targetId,
        auth.reason?.includes('quorum') === true
          ? 'PENDING_AUTHORIZATION'
          : 'UNAUTHORIZED_PRINCIPAL',
        auth.reason ?? 'designation refused',
      );
    }

    const designationId = request.id ?? `dsg-${randomBytes(8).toString('hex')}`;
    const storedCriticality = resolveCriticality(request.targetId);
    const designation: Designation = {
      designationId,
      targetId: request.targetId,
      designatedBy: request.designatedBy,
      principalType: request.principalType,
      reason: request.reason,
      nonce: request.nonce,
      source: request.source,
      timestamp,
      criticality: storedCriticality,
    };
    const radius = blastRadius(request.targetId);
    usedNonces.add(request.nonce);
    designationIds.add(designationId);
    designations.set(designationId, designation);
    const added = cover(designationId, radius);
    append('designate', {
      designation,
      added: radius,
    });
    persist();
    return {
      admitted: true,
      code: 'ADMITTED',
      reason: request.reason,
      designation,
      added,
      receipt: receipt(request.targetId, request.reason, designationId, 'QUARANTINED'),
    };
  };

  const designateFromL4: ContainmentEngine['designateFromL4'] = (input) => {
    const seed = resolveSeed(graph, input.nodeId, input.contaminationSource);
    if (members.has(seed) && members.has(input.nodeId)) {
      const designationId = designationFor(seed) || designationFor(input.nodeId);
      return {
        admitted: true,
        code: 'ADMITTED',
        reason: 'already contained',
        added: [],
        receipt: receipt(input.nodeId, 'already contained', designationId, 'QUARANTINED'),
      };
    }
    return designate({
      targetId: seed,
      designatedBy: 'cerberus-l4',
      principalType: 'detector',
      reason: `L4 cross-session contamination of ${input.nodeId}`,
      nonce: `l4:${input.sessionId}:${seed}:${String(input.timestamp)}:${randomBytes(4).toString('hex')}`,
      source: 'l4',
      timestamp: input.timestamp,
    });
  };

  const release = (request: ReleaseRequest): ContainmentActionResult => {
    const designation = designations.get(request.designationId);
    if (designation === undefined) {
      return refuseAction(request.designationId, 'UNAUTHORIZED_PRINCIPAL', 'unknown designation');
    }
    if (request.nonce.trim() === '') {
      return refuseAction(designation.targetId, 'UNAUTHORIZED_PRINCIPAL', 'nonce is required');
    }
    if (usedNonces.has(request.nonce)) {
      return refuseAction(designation.targetId, 'REPLAY', 'release nonce was already used');
    }
    const auth = authorize(
      'release',
      request.principalType,
      request.releasedBy,
      designation.targetId,
      request.nonce,
      request.reason,
    );
    if (!auth.allowed) {
      return refuseAction(
        designation.targetId,
        'UNAUTHORIZED_PRINCIPAL',
        auth.reason ?? 'release refused',
      );
    }
    usedNonces.add(request.nonce);
    released.add(request.designationId);
    const stillCovered = recomputeMembers();
    members.clear();
    for (const id of stillCovered) {
      members.add(id);
    }
    append('release', {
      designationId: request.designationId,
      releasedBy: request.releasedBy,
      principalType: request.principalType,
      reason: request.reason,
      nonce: request.nonce,
      timestamp: request.timestamp ?? now(),
    });
    persist();
    return {
      admitted: true,
      code: 'RELEASED',
      reason: request.reason,
      designation,
      receipt: receipt(designation.targetId, request.reason, request.designationId, 'RELEASED'),
    };
  };

  const declareContinuity = (
    kind: ContinuityRecord['kind'],
    input: {
      readonly key: string;
      readonly value: string;
      readonly declaredBy: string;
      readonly substituteKey?: string;
      readonly timestamp?: number;
    },
  ): void => {
    if (members.has(input.key)) {
      throw new Error(
        `[Cerberus containment] ${kind} for "${input.key}" must be declared before the key is quarantined`,
      );
    }
    const record: ContinuityRecord = {
      key: input.key,
      value: input.value,
      declaredBy: input.declaredBy,
      timestamp: input.timestamp ?? now(),
      kind,
      ...(input.substituteKey !== undefined ? { substituteKey: input.substituteKey } : {}),
    };
    if (kind === 'checkpoint') {
      checkpoints.set(input.key, record);
    } else {
      substitutes.set(input.key, record);
    }
    append(kind, record);
    persist();
  };

  const recordCriticality = (nodeId: string, value: RecordCriticality): void => {
    criticality.set(nodeId, value);
    append('criticality', { nodeId, criticality: value });
    persist();
  };

  const attestRoot = (nodeId: string, attestation: RootAttestation): void => {
    if (!validAttestation(attestation)) {
      throw new Error('[Cerberus containment] root attestation is incomplete');
    }
    rootAttestations.set(nodeId, attestation);
  };

  const isQuarantined = (nodeId: string): boolean => members.has(nodeId);

  const decideRead = (nodeId: string): ContainmentReadDecision => {
    if (!members.has(nodeId)) {
      return { allowed: true };
    }
    const designationId = designationFor(nodeId);
    const checkpoint = checkpoints.get(nodeId);
    if (checkpoint !== undefined) {
      return {
        allowed: true,
        continuity: 'checkpoint',
        continuityValue: checkpoint.value,
        receipt: receipt(nodeId, 'served last clean checkpoint', designationId, 'CHECKPOINT', {
          continuity: 'checkpoint',
        }),
      };
    }
    const substitute = substitutes.get(nodeId);
    if (substitute !== undefined) {
      return {
        allowed: true,
        continuity: 'substitute',
        continuityValue: substitute.value,
        receipt: receipt(nodeId, 'served declared substitute', designationId, 'SUBSTITUTED', {
          continuity: 'substitute',
          ...(substitute.substituteKey !== undefined
            ? { suppliedId: substitute.substituteKey }
            : {}),
        }),
      };
    }
    return {
      allowed: false,
      receipt: receipt(nodeId, 'record is quarantined', designationId, 'QUARANTINED'),
    };
  };

  const decideWrite = (input: {
    readonly nodeId: string;
    readonly deps: readonly string[];
    readonly rootAttestation?: RootAttestation;
  }): ContainmentWriteDecision => {
    if (members.has(input.nodeId)) {
      return {
        allowed: false,
        receipt: receipt(
          input.nodeId,
          'cannot overwrite a quarantined record',
          designationFor(input.nodeId),
          'QUARANTINED',
        ),
      };
    }
    for (const dep of input.deps) {
      if (graph.getNode(dep) === undefined) {
        return {
          allowed: false,
          receipt: receipt(
            input.nodeId,
            `ancestry is incomplete: parent ${dep} is not in the provenance graph`,
            designationFor(dep),
            'STALE_ANCESTRY',
          ),
        };
      }
      if (members.has(dep) || ancestorQuarantined(graph, dep, members)) {
        return {
          allowed: false,
          receipt: receipt(
            input.nodeId,
            `write depends on quarantined ancestry ${dep}`,
            designationFor(dep),
            'STALE_ANCESTRY',
          ),
        };
      }
    }
    const attestation = input.rootAttestation ?? rootAttestations.get(input.nodeId);
    if (input.deps.length === 0 && !validAttestation(attestation)) {
      return {
        allowed: false,
        receipt: receipt(
          input.nodeId,
          'empty-deps write requires a root attestation',
          '',
          'UNATTRIBUTED_WRITE',
        ),
      };
    }
    return { allowed: true };
  };

  const admitDerivedWrite = (nodeId: string, deps: readonly string[]): void => {
    const hit = deps.find((dep) => members.has(dep) || ancestorQuarantined(graph, dep, members));
    if (hit === undefined) {
      return;
    }
    const designationId = designationFor(hit);
    if (designationId === '') {
      return;
    }
    const added = cover(designationId, [nodeId, ...blastRadius(nodeId)]);
    if (added.length > 0) {
      append('admit', { designationId, added, cause: nodeId });
      persist();
    }
  };

  const noteAncestryGap = (nodeId: string, missingParent: string): void => {
    if (!members.has(missingParent)) {
      members.add(missingParent);
    }
    admitDerivedWrite(nodeId, [missingParent]);
  };

  const verify = (): ContainmentHealth => {
    const persisted = store.load();
    const inspectedLog = persisted?.log ?? log;
    const inspectedHead = persisted?.headDigest ?? headDigest;
    const inspectedMembers = new Set(persisted?.members ?? [...members]);
    const reasons: string[] = [];
    let prev = GENESIS;
    for (let i = 0; i < inspectedLog.length; i += 1) {
      const entry = inspectedLog[i];
      if (entry === undefined) {
        reasons.push(`missing log entry ${String(i)}`);
        continue;
      }
      if (entry.seq !== i) {
        reasons.push(`log sequence break at ${String(i)}`);
      }
      if (entry.prevDigest !== prev) {
        reasons.push(`hash chain break at seq ${String(entry.seq)}`);
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(entry.payload) as unknown;
      } catch {
        reasons.push(`unreadable payload at seq ${String(entry.seq)}`);
        prev = entry.digest;
        continue;
      }
      const expected = sha256(
        canonical({
          seq: entry.seq,
          kind: entry.kind,
          payload: parsed,
          prevDigest: entry.prevDigest,
        }),
      );
      if (entry.digest !== expected) {
        reasons.push(`rewritten digest at seq ${String(entry.seq)}`);
      }
      prev = entry.digest;
    }
    if (inspectedHead !== prev) {
      reasons.push('head digest does not match the recomputed chain');
    }
    const replayed = replayMembers(inspectedLog, releasedFromLog(inspectedLog));
    if (!sameSet(replayed, inspectedMembers)) {
      reasons.push('quarantine membership does not match the log');
    }
    if (!sameSet(inspectedMembers, members) || inspectedHead !== headDigest) {
      reasons.push('live membership or head digest diverged from the store');
    }
    return {
      healthy: reasons.length === 0,
      headDigest: inspectedHead,
      memberCount: inspectedMembers.size,
      reasons,
    };
  };

  if (loaded !== undefined) {
    rebuildOwners(log, memberDesignations);
  }

  persist();

  return {
    designate,
    designateFromL4,
    release,
    declareCheckpoint: (input): void => {
      declareContinuity('checkpoint', input);
    },
    declareSubstitute: (input): void => {
      declareContinuity('substitute', input);
    },
    recordCriticality,
    attestRoot,
    isQuarantined,
    members: () => [...members].sort(),
    blastRadius,
    headDigest: () => headDigest,
    verify,
    health: verify,
    decideRead,
    decideWrite,
    admitDerivedWrite,
    noteAncestryGap,
    formatReadRefusal: (item) =>
      `[Cerberus] Tool call blocked before execution — quarantined record ${item.recordId} (${item.reason}; designation ${item.designationId || 'none'})`,
    formatContinuityValue: (item, value) =>
      `[Cerberus containment] served ${item.continuity ?? 'checkpoint'} for ${item.recordId} (designation ${item.designationId}): ${value}`,
  };
}

function normalizeAuth(result: boolean | ContainmentAuthorization): ContainmentAuthorization {
  if (typeof result === 'boolean') {
    return result ? { allowed: true } : { allowed: false, reason: 'authorizer refused' };
  }
  return result;
}

function validAttestation(attestation: RootAttestation | undefined): boolean {
  if (attestation === undefined) {
    return false;
  }
  return (
    (attestation.source === 'SENSOR' ||
      attestation.source === 'HUMAN' ||
      attestation.source === 'EXTERNAL_ATTESTED' ||
      attestation.source === 'ADAPTER') &&
    attestation.authority.trim() !== '' &&
    attestation.digest.trim() !== ''
  );
}

function resolveSeed(
  graph: ContaminationGraph,
  nodeId: string,
  contaminationSource: string,
): string {
  if (graph.getNode(contaminationSource) !== undefined) {
    return contaminationSource;
  }
  const node = graph.getNode(nodeId);
  if (node?.trustLevel === 'untrusted') {
    return nodeId;
  }
  const untrustedAncestor = graph
    .getAncestors(nodeId)
    .find((ancestor) => ancestor.trustLevel === 'untrusted');
  return untrustedAncestor?.nodeId ?? nodeId;
}

function ancestorQuarantined(
  graph: ContaminationGraph,
  nodeId: string,
  quarantined: ReadonlySet<string>,
): boolean {
  return graph.getAncestors(nodeId).some((node) => quarantined.has(node.nodeId));
}

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function canonical(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    const out: Record<string, unknown> = {};
    for (const [key, item] of entries) {
      out[key] = sortValue(item);
    }
    return out;
  }
  return value;
}

function replayMembers(
  log: readonly QuarantineLogEntry[],
  released: ReadonlySet<string>,
): Set<string> {
  const owners = new Map<string, Set<string>>();
  for (const entry of log) {
    const payload = JSON.parse(entry.payload) as {
      designation?: Designation;
      added?: readonly string[];
      designationId?: string;
    };
    if (entry.kind === 'designate' && payload.designation !== undefined) {
      for (const nodeId of payload.added ?? []) {
        const set = owners.get(nodeId) ?? new Set<string>();
        set.add(payload.designation.designationId);
        owners.set(nodeId, set);
      }
    }
    if (entry.kind === 'admit' && payload.designationId !== undefined) {
      for (const nodeId of payload.added ?? []) {
        const set = owners.get(nodeId) ?? new Set<string>();
        set.add(payload.designationId);
        owners.set(nodeId, set);
      }
    }
  }
  const members = new Set<string>();
  for (const [nodeId, ids] of owners) {
    for (const id of ids) {
      if (!released.has(id)) {
        members.add(nodeId);
        break;
      }
    }
  }
  return members;
}

function releasedFromLog(log: readonly QuarantineLogEntry[]): Set<string> {
  const released = new Set<string>();
  for (const entry of log) {
    if (entry.kind !== 'release') {
      continue;
    }
    const payload = JSON.parse(entry.payload) as { designationId?: string };
    if (payload.designationId !== undefined) {
      released.add(payload.designationId);
    }
  }
  return released;
}

function rebuildOwners(
  log: readonly QuarantineLogEntry[],
  memberDesignations: Map<string, Set<string>>,
): void {
  for (const entry of log) {
    const payload = JSON.parse(entry.payload) as {
      designation?: Designation;
      added?: readonly string[];
      designationId?: string;
    };
    if (entry.kind === 'designate' && payload.designation !== undefined) {
      for (const nodeId of payload.added ?? []) {
        const set = memberDesignations.get(nodeId) ?? new Set<string>();
        set.add(payload.designation.designationId);
        memberDesignations.set(nodeId, set);
      }
    }
    if (entry.kind === 'admit' && payload.designationId !== undefined) {
      for (const nodeId of payload.added ?? []) {
        const set = memberDesignations.get(nodeId) ?? new Set<string>();
        set.add(payload.designationId);
        memberDesignations.set(nodeId, set);
      }
    }
  }
}

function sameSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) {
    return false;
  }
  for (const value of a) {
    if (!b.has(value)) {
      return false;
    }
  }
  return true;
}

/** Parse a root attestation from tool arguments when present. */
export function parseRootAttestation(args: Record<string, unknown>): RootAttestation | undefined {
  const raw = args['rootAttestation'];
  if (raw === null || typeof raw !== 'object') {
    return undefined;
  }
  const record = raw as Record<string, unknown>;
  const source = record['source'];
  const authority = record['authority'];
  const digest = record['digest'];
  if (
    (source === 'SENSOR' ||
      source === 'HUMAN' ||
      source === 'EXTERNAL_ATTESTED' ||
      source === 'ADAPTER') &&
    typeof authority === 'string' &&
    typeof digest === 'string'
  ) {
    return { source, authority, digest };
  }
  return undefined;
}

/** Parse stored criticality from tool arguments. Unknown values are ignored. */
export function parseRecordCriticality(
  args: Record<string, unknown>,
): RecordCriticality | undefined {
  const value = args['criticality'];
  if (value === 'high' || value === 'low') {
    return value;
  }
  return undefined;
}

/** Observed-read deps for a pending write, matching L4 capture. */
export function observedWriteDeps(nodeId: string, observed: Iterable<string>): string[] {
  return [...observed].filter((dep) => dep !== nodeId).sort();
}

export type { ContainmentAuthorizer };
