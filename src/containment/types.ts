/**
 * Opt-in memory containment (phase 1) — type contracts.
 *
 * Open core: in-process designation, blast-radius quarantine, scoped read
 * refusal, last-clean checkpoint continuity, and a hash-chained quarantine
 * log. Durable ledger, signed quorum, and successor rebuild stay in
 * `@cerberus-ai/enterprise`.
 */

/** Stored-record criticality. Missing values fail closed to `high`. */
export type RecordCriticality = 'high' | 'low';

/** Who is asking to designate or release. Agents are refused. */
export type ContainmentPrincipalType = 'operator' | 'detector' | 'agent';

/** Why a designation was admitted. */
export type DesignationSource = 'l4' | 'operator' | 'detector';

/** Continuity disposition when a quarantined critical key is read. */
export type ContinuityKind = 'checkpoint' | 'substitute';

/** Receipt returned with every contained read or refused write. */
export interface ContainmentReceipt {
  readonly recordId: string;
  readonly reason: string;
  readonly designationId: string;
  readonly code: ContainmentStatusCode;
  readonly timestamp: number;
  readonly continuity?: ContinuityKind;
  readonly suppliedId?: string;
}

/** Typed status for containment decisions. */
export type ContainmentStatusCode =
  | 'QUARANTINED'
  | 'STALE_ANCESTRY'
  | 'UNATTRIBUTED_WRITE'
  | 'UNAUTHORIZED_PRINCIPAL'
  | 'REPLAY'
  | 'PENDING_AUTHORIZATION'
  | 'RELEASED'
  | 'SUBSTITUTED'
  | 'CHECKPOINT';

/** Root attestation required for an empty-deps write when containment is on. */
export interface RootAttestation {
  readonly source: 'SENSOR' | 'HUMAN' | 'EXTERNAL_ATTESTED' | 'ADAPTER';
  readonly authority: string;
  readonly digest: string;
}

/** Designation request. Request `criticality` is ignored. */
export interface DesignationRequest {
  readonly targetId: string;
  readonly designatedBy: string;
  readonly principalType: ContainmentPrincipalType;
  readonly reason: string;
  readonly nonce: string;
  readonly source: DesignationSource;
  readonly timestamp?: number;
  /** Ignored. Criticality is taken from the stored record, fail-closed to high. */
  readonly criticality?: RecordCriticality;
  readonly id?: string;
}

/** Admitted designation. */
export interface Designation {
  readonly designationId: string;
  readonly targetId: string;
  readonly designatedBy: string;
  readonly principalType: ContainmentPrincipalType;
  readonly reason: string;
  readonly nonce: string;
  readonly source: DesignationSource;
  readonly timestamp: number;
  readonly criticality: RecordCriticality;
}

/** Explicit, authorized release of one designation's members. */
export interface ReleaseRequest {
  readonly designationId: string;
  readonly releasedBy: string;
  readonly principalType: ContainmentPrincipalType;
  readonly reason: string;
  readonly nonce: string;
  readonly timestamp?: number;
}

/** Result of designate / release. */
export interface ContainmentActionResult {
  readonly admitted: boolean;
  readonly code: ContainmentStatusCode | 'ADMITTED';
  readonly reason: string;
  readonly designation?: Designation;
  readonly added?: readonly string[];
  readonly receipt: ContainmentReceipt;
}

/** Authorizer hook input. Enterprise can require signed or quorum designations. */
export interface ContainmentAuthorizationRequest {
  readonly kind: 'designate' | 'release';
  readonly principalType: ContainmentPrincipalType;
  readonly principalId: string;
  readonly targetId: string;
  readonly criticality: RecordCriticality;
  readonly nonce: string;
  readonly reason: string;
}

/** Authorizer hook result. */
export interface ContainmentAuthorization {
  readonly allowed: boolean;
  readonly reason?: string;
}

export type ContainmentAuthorizer = (
  request: ContainmentAuthorizationRequest,
) => boolean | ContainmentAuthorization;

/** Hash-chained quarantine log entry. */
export type QuarantineLogKind =
  'designate' | 'admit' | 'release' | 'checkpoint' | 'substitute' | 'criticality';

export interface QuarantineLogEntry {
  readonly seq: number;
  readonly kind: QuarantineLogKind;
  readonly payload: string;
  readonly prevDigest: string;
  readonly digest: string;
}

/** Persistable containment snapshot. */
export interface ContainmentSnapshot {
  readonly log: readonly QuarantineLogEntry[];
  readonly headDigest: string;
  readonly usedNonces: readonly string[];
  readonly designationIds: readonly string[];
  readonly members: readonly string[];
  readonly designations: readonly Designation[];
  readonly releasedDesignationIds: readonly string[];
  readonly criticality: Readonly<Record<string, RecordCriticality>>;
  readonly checkpoints: Readonly<Record<string, ContinuityRecord>>;
  readonly substitutes: Readonly<Record<string, ContinuityRecord>>;
}

/** Last-clean checkpoint or substitute for a critical key. */
export interface ContinuityRecord {
  readonly key: string;
  readonly value: string;
  readonly declaredBy: string;
  readonly timestamp: number;
  readonly kind: ContinuityKind;
  readonly substituteKey?: string;
}

/**
 * Pluggable persistence for the quarantine log, nonces, and membership.
 * The default is in-memory. Implementations must persist nonces so replay
 * stays refused across process restarts when the store itself is durable.
 */
export interface ContainmentStore {
  load(): ContainmentSnapshot | undefined;
  save(snapshot: ContainmentSnapshot): void;
}

/** verify() / health() result. */
export interface ContainmentHealth {
  readonly healthy: boolean;
  readonly headDigest: string;
  readonly memberCount: number;
  readonly reasons: readonly string[];
}

/** Read decision for a memory key. */
export interface ContainmentReadDecision {
  readonly allowed: boolean;
  readonly receipt?: ContainmentReceipt;
  readonly continuityValue?: string;
  readonly continuity?: ContinuityKind;
}

/** Write decision for a memory key. */
export interface ContainmentWriteDecision {
  readonly allowed: boolean;
  readonly receipt?: ContainmentReceipt;
}

/** Opt-in containment configuration on `guard()`. */
export interface MemoryContainmentConfig {
  readonly mode: 'quarantine';
  readonly store?: ContainmentStore;
  readonly authorize?: ContainmentAuthorizer;
  readonly criticalityOf?: (nodeId: string) => RecordCriticality | undefined;
  readonly now?: () => number;
}

/** Live containment handle exposed on `guard()` when the feature is on. */
export interface ContainmentEngine {
  readonly designate: (request: DesignationRequest) => ContainmentActionResult;
  readonly designateFromL4: (input: {
    readonly nodeId: string;
    readonly contaminationSource: string;
    readonly sessionId: string;
    readonly timestamp: number;
  }) => ContainmentActionResult;
  readonly release: (request: ReleaseRequest) => ContainmentActionResult;
  readonly declareCheckpoint: (input: {
    readonly key: string;
    readonly value: string;
    readonly declaredBy: string;
    readonly timestamp?: number;
  }) => void;
  readonly declareSubstitute: (input: {
    readonly key: string;
    readonly value: string;
    readonly declaredBy: string;
    readonly substituteKey?: string;
    readonly timestamp?: number;
  }) => void;
  readonly recordCriticality: (nodeId: string, criticality: RecordCriticality) => void;
  readonly attestRoot: (nodeId: string, attestation: RootAttestation) => void;
  readonly isQuarantined: (nodeId: string) => boolean;
  readonly members: () => readonly string[];
  readonly blastRadius: (seedId: string) => readonly string[];
  readonly headDigest: () => string;
  readonly verify: () => ContainmentHealth;
  readonly health: () => ContainmentHealth;
  readonly decideRead: (nodeId: string) => ContainmentReadDecision;
  readonly decideWrite: (input: {
    readonly nodeId: string;
    readonly deps: readonly string[];
    readonly rootAttestation?: RootAttestation;
  }) => ContainmentWriteDecision;
  readonly admitDerivedWrite: (nodeId: string, deps: readonly string[]) => void;
  readonly noteAncestryGap: (nodeId: string, missingParent: string) => void;
  readonly formatReadRefusal: (receipt: ContainmentReceipt) => string;
  readonly formatContinuityValue: (receipt: ContainmentReceipt, value: string) => string;
}
