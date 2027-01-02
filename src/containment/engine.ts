/**
 * Opt-in quarantine engine.
 *
 * Designation uses the stored record's criticality. The quarantine set is
 * the seed plus transitive descendants. Later writes whose observed-read
 * deps intersect that set are refused with STALE_ANCESTRY and never land.
 * Release is an explicit authorized log entry.
 */

import { randomBytes } from 'node:crypto';
import type { ContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import { ContainmentError } from './errors.js';
import { bindAttestationDigest, canonicalJson, chainDigest, GENESIS_DIGEST } from './hash.js';
import {
  expandedMatchesPrepared,
  expandContentForms,
  MAX_WRITE_DECODE_MS,
  prepareQuarantineContent,
  type PreparedQuarantineContent,
} from './canonicalize.js';
import { createMemoryContainmentStore } from './store.js';
import type {
  AuthorizerDecision,
  ContainmentEngine,
  ContainmentHealth,
  ContainmentOptions,
  ContainmentStore,
  ContinuityDeclaration,
  ContinuityServe,
  Designation,
  DesignationAuthorizer,
  DesignationRequest,
  QuarantineLogEntry,
  QuarantineLogKind,
  QuarantineReceipt,
  ReadDecision,
  RecordCriticality,
  ReleaseRequest,
  RootAttestation,
  StoredRecordMeta,
  WriteAdmissionInput,
} from './types.js';

const META_PREFIX = 'meta:';
const NONCE_PREFIX = 'nonce:';
const MEMBER_PREFIX = 'member:';
const DESIGNATION_PREFIX = 'designation:';
const CONTINUITY_PREFIX = 'continuity:';
const RELEASE_PREFIX = 'released:';
const CONTENT_PREFIX = 'content:';
const LOG_KEY = 'log';
const HEAD_KEY = 'head';
const SEQ_KEY = 'seq';

function defaultAuthorizer(
  request: DesignationRequest | ReleaseRequest,
  _stored: StoredRecordMeta,
): AuthorizerDecision {
  if (request.principalKind === 'agent') {
    return { allowed: false, reason: 'agent principals cannot designate or release' };
  }
  const actor = 'designatedBy' in request ? request.designatedBy : request.releasedBy;
  if (actor.trim().length === 0) {
    return { allowed: false, reason: 'missing principal' };
  }
  return { allowed: true };
}

function failClosedCriticality(value: RecordCriticality | undefined): RecordCriticality {
  return value === 'LOW' ? 'LOW' : 'HIGH';
}

function newId(prefix: string): string {
  return `${prefix}-${randomBytes(8).toString('hex')}`;
}

function parseJson<T>(raw: string | undefined): T | undefined {
  if (raw === undefined) {
    return undefined;
  }
  return JSON.parse(raw) as T;
}

/** Create the phase-1 containment engine. Call only when mode is quarantine. */
export function createContainmentEngine(options: ContainmentOptions): ContainmentEngine {
  const graph: ContaminationGraph = options.graph;
  const ledger: ProvenanceLedger = options.ledger;
  const store: ContainmentStore = options.store ?? createMemoryContainmentStore();
  const authorizer: DesignationAuthorizer = options.authorizer ?? defaultAuthorizer;
  const now = options.now ?? Date.now;
  const decodeBudgetMs = options.decodeBudgetMs ?? MAX_WRITE_DECODE_MS;
  if (!Number.isFinite(decodeBudgetMs) || decodeBudgetMs <= 0) {
    throw new Error('containment decodeBudgetMs must be a positive finite number');
  }

  const membership = new Set<string>();
  const quarantineCarry = new Set<string>();
  const preparedContent = new Map<string, PreparedQuarantineContent>();
  const writeStartedAt = new Map<string, number>();
  for (const key of store.keys()) {
    if (key.startsWith(MEMBER_PREFIX)) {
      membership.add(key.slice(MEMBER_PREFIX.length));
    }
  }

  const persistMembership = (): void => {
    for (const key of store.keys()) {
      if (key.startsWith(MEMBER_PREFIX) && !membership.has(key.slice(MEMBER_PREFIX.length))) {
        store.delete(key);
      }
    }
    for (const id of membership) {
      store.put(`${MEMBER_PREFIX}${id}`, '1');
    }
  };

  const readLog = (): QuarantineLogEntry[] => {
    return parseJson<QuarantineLogEntry[]>(store.get(LOG_KEY)) ?? [];
  };

  const headDigest = (): string => store.get(HEAD_KEY) ?? GENESIS_DIGEST;

  const appendLog = (kind: QuarantineLogKind, payload: unknown): QuarantineLogEntry => {
    const log = readLog();
    const seq = Number(store.get(SEQ_KEY) ?? '0') + 1;
    const prevDigest = headDigest();
    const payloadText = canonicalJson(payload);
    const digest = chainDigest(seq, kind, payloadText, prevDigest);
    const entry: QuarantineLogEntry = { seq, kind, payload: payloadText, prevDigest, digest };
    log.push(entry);
    store.put(LOG_KEY, JSON.stringify(log));
    store.put(HEAD_KEY, digest);
    store.put(SEQ_KEY, String(seq));
    return entry;
  };

  const storedMeta = (nodeId: string): StoredRecordMeta => {
    const stored = parseJson<StoredRecordMeta>(store.get(`${META_PREFIX}${nodeId}`));
    if (stored) {
      return {
        nodeId,
        criticality: failClosedCriticality(stored.criticality),
        timestamp: stored.timestamp,
        ...(stored.rootAttestation !== undefined
          ? { rootAttestation: stored.rootAttestation }
          : {}),
      };
    }
    return { nodeId, criticality: 'HIGH', timestamp: 0 };
  };

  const noteWrite = (input: WriteAdmissionInput): void => {
    const meta: StoredRecordMeta = {
      nodeId: input.nodeId,
      criticality: failClosedCriticality(input.criticality),
      timestamp: input.timestamp ?? now(),
      ...(input.rootAttestation !== undefined ? { rootAttestation: input.rootAttestation } : {}),
    };
    store.put(`${META_PREFIX}${input.nodeId}`, JSON.stringify(meta));
  };

  const receipt = (
    recordId: string,
    reason: string,
    designationId: string,
    code: QuarantineReceipt['code'],
  ): QuarantineReceipt => ({ recordId, reason, designationId, code });

  const ledgerDescendants = (seedId: string): readonly string[] => {
    try {
      return ledger.getDescendants(seedId);
    } catch {
      return [];
    }
  };

  const blastRadius = (seedId: string): readonly string[] => {
    const ids = new Set<string>([seedId]);
    for (const node of graph.getDescendants(seedId)) {
      ids.add(node.nodeId);
    }
    for (const id of ledgerDescendants(seedId)) {
      ids.add(id);
    }
    return [...ids].sort();
  };

  const designations = (): readonly Designation[] => {
    const rows: Designation[] = [];
    for (const key of store.keys()) {
      if (!key.startsWith(DESIGNATION_PREFIX)) {
        continue;
      }
      const row = parseJson<Designation>(store.get(key));
      if (row) {
        rows.push(row);
      }
    }
    return rows.sort((a, b) => a.timestamp - b.timestamp);
  };

  const designationFor = (nodeId: string): string => {
    for (const designation of designations()) {
      if (designation.targetId === nodeId) {
        return designation.designationId;
      }
      if (blastRadius(designation.targetId).includes(nodeId)) {
        return designation.designationId;
      }
    }
    return 'unknown';
  };

  const consumeNonce = (nonce: string, purpose: string): void => {
    if (nonce.trim().length === 0) {
      throw new ContainmentError(
        'REPLAY',
        receipt('', 'nonce required', 'none', 'REPLAY'),
        '[Cerberus] designation nonce is required',
      );
    }
    if (store.get(`${NONCE_PREFIX}${nonce}`) !== undefined) {
      throw new ContainmentError(
        'REPLAY',
        receipt('', `replayed nonce ${nonce}`, 'none', 'REPLAY'),
        `[Cerberus] replayed nonce ${nonce}`,
      );
    }
    store.put(`${NONCE_PREFIX}${nonce}`, purpose);
    appendLog('nonce', { nonce, purpose });
  };

  const authorize = (
    request: DesignationRequest | ReleaseRequest,
    stored: StoredRecordMeta,
  ): void => {
    const baseline = defaultAuthorizer(request, stored);
    if (!baseline.allowed) {
      throw new ContainmentError(
        'UNAUTHORIZED_PRINCIPAL',
        receipt(stored.nodeId, baseline.reason ?? 'unauthorized', 'none', 'UNAUTHORIZED_PRINCIPAL'),
      );
    }
    const decision = authorizer(request, stored);
    if (!decision.allowed) {
      throw new ContainmentError(
        'UNAUTHORIZED_PRINCIPAL',
        receipt(
          stored.nodeId,
          decision.reason ?? 'authorizer refused',
          'none',
          'UNAUTHORIZED_PRINCIPAL',
        ),
      );
    }
  };

  const admitMembers = (ids: readonly string[], designationId: string, reason: string): void => {
    const added: string[] = [];
    for (const id of ids) {
      if (!membership.has(id)) {
        lastMatchedContent = undefined;
        membership.add(id);
        added.push(id);
      }
    }
    if (added.length === 0) {
      return;
    }
    persistMembership();
    preparedContent.clear();
    appendLog('admit', { designationId, reason, added: [...added].sort() });
  };

  const seedIdsFor = (nodeId: string): string[] => {
    const seeds = new Set<string>();
    const node = graph.getNode(nodeId);
    if (node?.trustLevel === 'untrusted') {
      seeds.add(nodeId);
    }
    for (const ancestor of graph.getAncestors(nodeId)) {
      if (ancestor.trustLevel === 'untrusted') {
        seeds.add(ancestor.nodeId);
      }
    }
    if (seeds.size === 0) {
      seeds.add(nodeId);
    }
    return [...seeds].sort();
  };

  const designate = (request: DesignationRequest): Designation => {
    const stored = storedMeta(request.targetId);
    authorize(request, stored);
    consumeNonce(request.nonce, `designate:${request.targetId}`);
    const designation: Designation = {
      designationId: newId('des'),
      targetId: request.targetId,
      designatedBy: request.designatedBy,
      principalKind: request.principalKind,
      source: request.source,
      reason: request.reason,
      timestamp: request.timestamp ?? now(),
      nonce: request.nonce,
      criticality: stored.criticality,
    };
    store.delete(`${RELEASE_PREFIX}${request.targetId}`);
    store.put(`${DESIGNATION_PREFIX}${designation.designationId}`, JSON.stringify(designation));
    appendLog('designate', designation);
    admitMembers(blastRadius(request.targetId), designation.designationId, request.reason);
    return designation;
  };

  const designateFromL4 = (nodeId: string, reason: string, timestamp?: number): Designation => {
    const seeds = seedIdsFor(nodeId);
    let last: Designation | undefined;
    for (const seed of seeds) {
      if (isReleased(seed) || (membership.has(seed) && membership.has(nodeId))) {
        continue;
      }
      last = designate({
        targetId: seed,
        designatedBy: 'cerberus-l4',
        principalKind: 'detector',
        source: 'L4',
        reason,
        nonce: newId('l4'),
        ...(timestamp !== undefined ? { timestamp } : {}),
      });
    }
    if (last) {
      return last;
    }
    const existing = designations().find((entry) => seeds.includes(entry.targetId));
    if (existing) {
      if (!isReleased(existing.targetId)) {
        admitMembers(blastRadius(existing.targetId), existing.designationId, reason);
      }
      return existing;
    }
    if (seeds.every((seed) => isReleased(seed))) {
      const released = designations().find((entry) => entry.targetId === nodeId);
      if (released) {
        return released;
      }
    }
    return designate({
      targetId: nodeId,
      designatedBy: 'cerberus-l4',
      principalKind: 'detector',
      source: 'L4',
      reason,
      nonce: newId('l4'),
      ...(timestamp !== undefined ? { timestamp } : {}),
    });
  };

  const release = (request: ReleaseRequest): void => {
    const stored = storedMeta(request.targetId);
    authorize(request, stored);
    consumeNonce(request.nonce, `release:${request.targetId}`);
    if (!membership.has(request.targetId)) {
      throw new ContainmentError(
        'RELEASE_DENIED',
        receipt(request.targetId, 'record is not quarantined', 'none', 'RELEASE_DENIED'),
      );
    }
    lastMatchedContent = undefined;
    membership.delete(request.targetId);
    if (request.coverLineage === true) {
      for (const descendant of graph.getDescendants(request.targetId)) {
        const stillHeld = graph
          .getAncestors(descendant.nodeId)
          .some((ancestor) => membership.has(ancestor.nodeId));
        if (!stillHeld) {
          membership.delete(descendant.nodeId);
        }
      }
    }
    persistMembership();
    preparedContent.clear();
    store.put(
      `${RELEASE_PREFIX}${request.targetId}`,
      JSON.stringify({
        targetId: request.targetId,
        timestamp: request.timestamp ?? now(),
        contentTimestamp: graph.getNode(request.targetId)?.timestamp ?? 0,
      }),
    );
    appendLog('release', {
      targetId: request.targetId,
      releasedBy: request.releasedBy,
      principalKind: request.principalKind,
      reason: request.reason,
      nonce: request.nonce,
      timestamp: request.timestamp ?? now(),
    });
  };

  const budgetExceeded = (startedAt: number): boolean =>
    membership.size > 0 && now() - startedAt >= decodeBudgetMs;

  const refuseOverBudget = (nodeId: string): never => {
    throw new ContainmentError(
      'STALE_ANCESTRY',
      receipt(
        nodeId,
        'write content derives from a quarantined record',
        designationFor(nodeId),
        'STALE_ANCESTRY',
      ),
    );
  };

  const beginWriteBudget = (nodeId: string): void => {
    writeStartedAt.set(nodeId, now());
  };

  const admitWrite = (input: WriteAdmissionInput): void => {
    if (!writeStartedAt.has(input.nodeId)) {
      writeStartedAt.set(input.nodeId, now());
    }
    try {
      admitWriteBody(input);
    } catch (error: unknown) {
      writeStartedAt.delete(input.nodeId);
      throw error;
    }
  };

  const admitWriteBody = (input: WriteAdmissionInput): void => {
    for (const dep of input.deps) {
      if (graph.getNode(dep) === undefined && ledger.getLatestWrite(dep) === undefined) {
        throw new ContainmentError(
          'PROVENANCE_INCOMPLETE',
          receipt(input.nodeId, `unresolvable parent ${dep}`, 'none', 'PROVENANCE_INCOMPLETE'),
        );
      }
    }
    const carried = [...quarantineCarry].filter((dep) => dep !== input.nodeId);
    const claimed = [...input.deps, ...carried];
    const stale = claimed.filter((dep) => membership.has(dep) || quarantinedAncestor(dep));
    if (stale.length > 0 || membership.has(input.nodeId) || quarantinedAncestor(input.nodeId)) {
      const parent = stale[0] ?? input.nodeId;
      throw new ContainmentError(
        'STALE_ANCESTRY',
        receipt(
          input.nodeId,
          `write depends on quarantined record ${parent}`,
          designationFor(parent),
          'STALE_ANCESTRY',
        ),
      );
    }
    if (input.deps.length === 0 && carried.length === 0) {
      const content = input.content ?? '';
      if (
        input.rootAttestation === undefined ||
        input.rootAttestation.digest !== bindAttestationDigest(input.nodeId, content)
      ) {
        throw new ContainmentError(
          'UNATTRIBUTED_WRITE',
          receipt(
            input.nodeId,
            'empty deps require a per-write attestation bound to key and content',
            'none',
            'UNATTRIBUTED_WRITE',
          ),
        );
      }
    }
    const startedAt = writeStartedAt.get(input.nodeId) ?? now();
    if (input.content !== undefined && derivesFromQuarantine(input.content, startedAt)) {
      throw new ContainmentError(
        'STALE_ANCESTRY',
        receipt(
          input.nodeId,
          'write content derives from a quarantined record',
          designationFor(input.nodeId),
          'STALE_ANCESTRY',
        ),
      );
    }
    if (budgetExceeded(startedAt)) {
      refuseOverBudget(input.nodeId);
    }
  };

  const commitWrite = (input: WriteAdmissionInput): void => {
    const startedAt = writeStartedAt.get(input.nodeId) ?? now();
    if (budgetExceeded(startedAt)) {
      writeStartedAt.delete(input.nodeId);
      refuseOverBudget(input.nodeId);
    }
    admitWrite(input);
    if (budgetExceeded(writeStartedAt.get(input.nodeId) ?? startedAt)) {
      writeStartedAt.delete(input.nodeId);
      refuseOverBudget(input.nodeId);
    }
    noteWrite(input);
    if (input.content !== undefined) {
      store.put(`${CONTENT_PREFIX}${input.nodeId}`, input.content);
    }
    store.delete(`${RELEASE_PREFIX}${input.nodeId}`);
    writeStartedAt.delete(input.nodeId);
  };

  const isReleased = (nodeId: string): boolean => {
    const released = parseJson<{ contentTimestamp?: number }>(
      store.get(`${RELEASE_PREFIX}${nodeId}`),
    );
    if (!released) {
      return false;
    }
    const node = graph.getNode(nodeId);
    if (!node) {
      return true;
    }
    return node.timestamp <= (released.contentTimestamp ?? 0);
  };

  const continuityOf = (key: string): ContinuityDeclaration | undefined => {
    return parseJson<ContinuityDeclaration>(store.get(`${CONTINUITY_PREFIX}${key}`));
  };

  const declareCheckpoint = (input: {
    readonly key: string;
    readonly content: string;
    readonly declaredBy: string;
    readonly timestamp?: number;
  }): ContinuityDeclaration => {
    if (membership.has(input.key)) {
      throw new ContainmentError(
        'CONTINUITY_REFUSED',
        receipt(
          input.key,
          'checkpoint must be declared before the key is quarantined',
          designationFor(input.key),
          'CONTINUITY_REFUSED',
        ),
      );
    }
    const declaration: ContinuityDeclaration = {
      declarationId: newId('chk'),
      key: input.key,
      kind: 'checkpoint',
      checkpointContent: input.content,
      declaredBy: input.declaredBy,
      timestamp: input.timestamp ?? now(),
    };
    store.put(`${CONTINUITY_PREFIX}${input.key}`, JSON.stringify(declaration));
    appendLog('continuity', declaration);
    return declaration;
  };

  const declareSubstitute = (input: {
    readonly key: string;
    readonly substituteKey: string;
    readonly declaredBy: string;
    readonly timestamp?: number;
  }): ContinuityDeclaration => {
    if (membership.has(input.key) || membership.has(input.substituteKey)) {
      throw new ContainmentError(
        'CONTINUITY_REFUSED',
        receipt(
          input.key,
          'substitute must be declared on clean keys before quarantine',
          designationFor(input.key),
          'CONTINUITY_REFUSED',
        ),
      );
    }
    const declaration: ContinuityDeclaration = {
      declarationId: newId('sub'),
      key: input.key,
      kind: 'substitute',
      substituteKey: input.substituteKey,
      declaredBy: input.declaredBy,
      timestamp: input.timestamp ?? now(),
    };
    store.put(`${CONTINUITY_PREFIX}${input.key}`, JSON.stringify(declaration));
    appendLog('continuity', declaration);
    return declaration;
  };

  const quarantinedAncestor = (nodeId: string): boolean => {
    return graph.getAncestors(nodeId).some((ancestor) => membership.has(ancestor.nodeId));
  };

  let lastMatchedContent: string | undefined;
  let lastMatch = false;

  const preparedFor = (member: string): PreparedQuarantineContent | undefined => {
    const quarantined = store.get(`${CONTENT_PREFIX}${member}`);
    if (quarantined === undefined || quarantined.length === 0) {
      return undefined;
    }
    const cached = preparedContent.get(member);
    if (cached !== undefined) {
      return cached;
    }
    const prepared = prepareQuarantineContent(quarantined);
    preparedContent.set(member, prepared);
    return prepared;
  };

  const copiesQuarantine = (content: string, startedAt = now()): boolean => {
    if (membership.size === 0) {
      return false;
    }
    if (content === lastMatchedContent) {
      return lastMatch || budgetExceeded(startedAt);
    }
    const expanded = expandContentForms(content, startedAt, decodeBudgetMs, now);
    if (expanded.bomb || budgetExceeded(startedAt)) {
      return true;
    }
    for (const member of membership) {
      const prepared = preparedFor(member);
      if (prepared !== undefined && expandedMatchesPrepared(expanded, prepared)) {
        lastMatchedContent = content;
        lastMatch = true;
        return true;
      }
      if (budgetExceeded(startedAt)) {
        return true;
      }
    }
    if (budgetExceeded(startedAt)) {
      return true;
    }
    lastMatchedContent = content;
    lastMatch = false;
    return false;
  };

  const derivesFromQuarantine = (content: string, startedAt = now()): boolean =>
    copiesQuarantine(content, startedAt);

  const decideRead = (nodeId: string): ReadDecision => {
    if (!membership.has(nodeId) && !quarantinedAncestor(nodeId)) {
      return { allowed: true };
    }
    const designationId = designationFor(nodeId);
    const declared = continuityOf(nodeId);
    if (declared?.kind === 'checkpoint' && declared.checkpointContent !== undefined) {
      const serve: ContinuityServe = {
        recordId: nodeId,
        designationId,
        kind: 'checkpoint',
        content: declared.checkpointContent,
        marked: `[Cerberus] Continuity checkpoint — ${JSON.stringify({
          recordId: nodeId,
          designationId,
          declarationId: declared.declarationId,
        })}\n${declared.checkpointContent}`,
      };
      return { allowed: true, continuity: serve };
    }
    if (declared?.kind === 'substitute' && declared.substituteKey !== undefined) {
      const substituteKey = declared.substituteKey;
      const substituteContent = store.get(`${CONTENT_PREFIX}${substituteKey}`);
      const substituteBlocked =
        membership.has(substituteKey) ||
        quarantinedAncestor(substituteKey) ||
        (substituteContent !== undefined && copiesQuarantine(substituteContent));
      if (!substituteBlocked && substituteContent !== undefined) {
        const serve: ContinuityServe = {
          recordId: nodeId,
          designationId,
          kind: 'substitute',
          content: substituteContent,
          marked: `[Cerberus] Continuity substitute — ${JSON.stringify({
            recordId: nodeId,
            designationId,
            substituteKey,
            declarationId: declared.declarationId,
          })}\n${substituteContent}`,
        };
        return { allowed: true, continuity: serve };
      }
    }
    return {
      allowed: false,
      receipt: receipt(nodeId, 'record is quarantined', designationId, 'QUARANTINED'),
    };
  };

  const recomputeMembersFromLog = (log: readonly QuarantineLogEntry[]): Set<string> => {
    const members = new Set<string>();
    for (const entry of log) {
      if (entry.kind === 'admit') {
        const payload = JSON.parse(entry.payload) as { added?: readonly string[] };
        for (const id of payload.added ?? []) {
          members.add(id);
        }
      }
      if (entry.kind === 'release') {
        const payload = JSON.parse(entry.payload) as { targetId?: string };
        if (payload.targetId !== undefined) {
          members.delete(payload.targetId);
        }
      }
    }
    return members;
  };

  const verify = (): ContainmentHealth => {
    const reasons: string[] = [];
    const log = readLog();
    let prev = GENESIS_DIGEST;
    for (const entry of log) {
      const expected = chainDigest(entry.seq, entry.kind, entry.payload, entry.prevDigest);
      if (entry.prevDigest !== prev) {
        reasons.push(`broken prev digest at seq ${String(entry.seq)}`);
      }
      if (entry.digest !== expected) {
        reasons.push(`rewritten digest at seq ${String(entry.seq)}`);
      }
      prev = entry.digest;
    }
    const storedHead = headDigest();
    const expectedHead =
      log.length === 0 ? GENESIS_DIGEST : (log[log.length - 1]?.digest ?? GENESIS_DIGEST);
    if (storedHead !== expectedHead) {
      reasons.push('head digest does not match the log');
    }
    const recomputed = recomputeMembersFromLog(log);
    const live = new Set(membership);
    for (const key of store.keys()) {
      if (key.startsWith(MEMBER_PREFIX)) {
        live.add(key.slice(MEMBER_PREFIX.length));
      }
    }
    for (const id of recomputed) {
      if (!live.has(id) || !membership.has(id)) {
        reasons.push(`deleted member ${id}`);
      }
    }
    for (const id of membership) {
      if (!recomputed.has(id)) {
        reasons.push(`member ${id} is not in the log`);
      }
    }
    return {
      ok: reasons.length === 0,
      headDigest: storedHead,
      memberCount: membership.size,
      reasons,
    };
  };

  persistMembership();

  return {
    enabled: true,
    noteWrite,
    beginWriteBudget,
    admitWrite,
    commitWrite,
    isReleased,
    noteQuarantinedRead: (nodeId: string): void => {
      quarantineCarry.add(nodeId);
    },
    clearQuarantineCarry: (): void => {
      quarantineCarry.clear();
    },
    attestationDigest: bindAttestationDigest,
    storedMeta,
    designate,
    designateFromL4,
    release,
    isQuarantined: (nodeId: string): boolean =>
      membership.has(nodeId) || quarantinedAncestor(nodeId),
    contentBlocked: (content: string): boolean => copiesQuarantine(content, now()),
    members: (): readonly string[] => [...membership].sort(),
    blastRadius,
    decideRead,
    declareCheckpoint,
    declareSubstitute,
    verify,
    headDigest,
    log: (): readonly QuarantineLogEntry[] => readLog(),
    designations,
    debugMembership: (): Set<string> => membership,
    debugSetHeadDigest: (digest: string): void => {
      store.put(HEAD_KEY, digest);
    },
    exportStore: (): Readonly<Record<string, string>> => {
      const entries: Record<string, string> = {};
      for (const key of store.keys()) {
        const value = store.get(key);
        if (value !== undefined) {
          entries[key] = value;
        }
      }
      return entries;
    },
    importStore: (entries: Readonly<Record<string, string>>): void => {
      for (const key of store.keys()) {
        store.delete(key);
      }
      membership.clear();
      preparedContent.clear();
      lastMatchedContent = undefined;
      for (const [key, value] of Object.entries(entries)) {
        store.put(key, value);
        if (key.startsWith(MEMBER_PREFIX)) {
          membership.add(key.slice(MEMBER_PREFIX.length));
        }
      }
    },
  };
}

export function resolveWriteCriticality(value: unknown): RecordCriticality | undefined {
  if (value === 'LOW' || value === 'HIGH') {
    return value;
  }
  return undefined;
}

export function resolveRootAttestation(value: unknown): RootAttestation | undefined {
  if (value === null || typeof value !== 'object') {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  const source = record['source'];
  const authority = record['authority'];
  const digest = record['digest'];
  if (
    (source === 'SENSOR' ||
      source === 'HUMAN' ||
      source === 'EXTERNAL_ATTESTED' ||
      source === 'ADAPTER') &&
    typeof authority === 'string' &&
    authority.length > 0 &&
    typeof digest === 'string' &&
    digest.length > 0
  ) {
    return { source, authority, digest };
  }
  return undefined;
}
