/**
 * Opt-in memory containment — type contracts (phase 1, open core).
 *
 * Default is off. When enabled, an L4 hit or an authorized designation
 * quarantines a seed and its descendants. Reads of that set are refused
 * or served from a declared checkpoint. Signed quorum, a durable ledger,
 * and successor rebuild stay in Enterprise phase 2.
 */

import type { ContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';

/** Stored on the record at write time. Missing values fail closed to HIGH. */
export type RecordCriticality = 'HIGH' | 'LOW';

/** Who is asking to designate or release. Agents are never eligible. */
export type DesignationPrincipalKind = 'detector' | 'operator' | 'human' | 'agent';

/** Why a designation was opened. */
export type DesignationSource = 'L4' | 'DETECTOR' | 'OPERATOR' | 'HUMAN';

/** Root writes with empty deps must declare where the content came from. */
export type RootAttestationSource = 'SENSOR' | 'HUMAN' | 'EXTERNAL_ATTESTED' | 'ADAPTER';

export interface RootAttestation {
  readonly source: RootAttestationSource;
  readonly authority: string;
  readonly digest: string;
}

/** Metadata stored with a memory record. Criticality is never taken from a designation request. */
export interface StoredRecordMeta {
  readonly nodeId: string;
  readonly criticality: RecordCriticality;
  readonly rootAttestation?: RootAttestation;
  readonly timestamp: number;
}

export interface Designation {
  readonly designationId: string;
  readonly targetId: string;
  readonly designatedBy: string;
  readonly principalKind: DesignationPrincipalKind;
  readonly source: DesignationSource;
  readonly reason: string;
  readonly timestamp: number;
  readonly nonce: string;
  /** Copied from the stored record, or HIGH when the record has no stored value. */
  readonly criticality: RecordCriticality;
}

export interface QuarantineReceipt {
  readonly recordId: string;
  readonly reason: string;
  readonly designationId: string;
  readonly code: ContainmentErrorCode;
}

export type ContainmentErrorCode =
  | 'QUARANTINED'
  | 'STALE_ANCESTRY'
  | 'UNATTRIBUTED_WRITE'
  | 'PROVENANCE_INCOMPLETE'
  | 'UNAUTHORIZED_PRINCIPAL'
  | 'REPLAY'
  | 'RELEASE_DENIED'
  | 'CONTINUITY_REFUSED'
  | 'TAMPERED';

export interface ContinuityDeclaration {
  readonly declarationId: string;
  readonly key: string;
  readonly kind: 'checkpoint' | 'substitute';
  readonly checkpointContent?: string;
  readonly substituteKey?: string;
  readonly declaredBy: string;
  readonly timestamp: number;
}

export interface ContinuityServe {
  readonly recordId: string;
  readonly designationId: string;
  readonly kind: 'checkpoint' | 'substitute';
  readonly content: string;
  readonly marked: string;
}

export type QuarantineLogKind = 'designate' | 'admit' | 'release' | 'continuity' | 'nonce';

export interface QuarantineLogEntry {
  readonly seq: number;
  readonly kind: QuarantineLogKind;
  readonly payload: string;
  readonly prevDigest: string;
  readonly digest: string;
}

export interface ContainmentHealth {
  readonly ok: boolean;
  readonly headDigest: string;
  readonly memberCount: number;
  readonly reasons: readonly string[];
}

/**
 * Pluggable persistence for designations, nonces, membership, the hash
 * chain, and continuity declarations. The in-memory default is process-local.
 */
export interface ContainmentStore {
  readonly get: (key: string) => string | undefined;
  readonly put: (key: string, value: string) => void;
  readonly delete: (key: string) => void;
  readonly keys: () => readonly string[];
}

export interface DesignationRequest {
  readonly targetId: string;
  readonly designatedBy: string;
  readonly principalKind: DesignationPrincipalKind;
  readonly source: DesignationSource;
  readonly reason: string;
  readonly nonce: string;
  readonly timestamp?: number;
  /**
   * Ignored. Criticality is read from the stored record and fails closed
   * to HIGH. Present so a caller cannot smuggle a lower value.
   */
  readonly criticality?: RecordCriticality;
}

export interface ReleaseRequest {
  readonly targetId: string;
  readonly releasedBy: string;
  readonly principalKind: DesignationPrincipalKind;
  readonly reason: string;
  readonly nonce: string;
  readonly timestamp?: number;
  /**
   * When true, also release descendants of `targetId`. A descendant stays
   * withheld while any quarantined ancestor remains, even if the descendant
   * itself was released.
   */
  readonly coverLineage?: boolean;
}

export interface AuthorizerDecision {
  readonly allowed: boolean;
  readonly reason?: string;
}

/**
 * Optional hook. Enterprise can later require a signed designation or a
 * quorum. Phase 1 default allows a detector, operator, or human, and
 * refuses agents.
 */
export type DesignationAuthorizer = (
  request: DesignationRequest | ReleaseRequest,
  stored: StoredRecordMeta,
) => AuthorizerDecision;

export interface ContainmentOptions {
  readonly mode: 'quarantine';
  readonly store?: ContainmentStore;
  readonly authorizer?: DesignationAuthorizer;
  readonly graph: ContaminationGraph;
  readonly ledger: ProvenanceLedger;
  readonly now?: () => number;
  /** Per-write content-match budget in milliseconds. Default 2000. */
  readonly decodeBudgetMs?: number;
}

export interface WriteAdmissionInput {
  readonly nodeId: string;
  readonly deps: readonly string[];
  readonly content?: string;
  readonly criticality?: RecordCriticality;
  readonly rootAttestation?: RootAttestation;
  readonly timestamp?: number;
}

export interface ReadDecision {
  readonly allowed: boolean;
  readonly receipt?: QuarantineReceipt;
  readonly continuity?: ContinuityServe;
}

export interface ContainmentEngine {
  readonly enabled: true;
  readonly noteWrite: (input: WriteAdmissionInput) => void;
  readonly beginWriteBudget: (nodeId: string) => void;
  readonly admitWrite: (input: WriteAdmissionInput) => void;
  readonly commitWrite: (input: WriteAdmissionInput) => void;
  readonly isReleased: (nodeId: string) => boolean;
  readonly noteQuarantinedRead: (nodeId: string) => void;
  readonly clearQuarantineCarry: () => void;
  readonly attestationDigest: (nodeId: string, content: string) => string;
  readonly exportStore: () => Readonly<Record<string, string>>;
  readonly importStore: (entries: Readonly<Record<string, string>>) => void;
  readonly storedMeta: (nodeId: string) => StoredRecordMeta;
  readonly designate: (request: DesignationRequest) => Designation;
  readonly designateFromL4: (nodeId: string, reason: string, timestamp?: number) => Designation;
  readonly release: (request: ReleaseRequest) => void;
  readonly isQuarantined: (nodeId: string) => boolean;
  readonly contentBlocked: (content: string) => boolean;
  readonly members: () => readonly string[];
  readonly blastRadius: (seedId: string) => readonly string[];
  readonly decideRead: (nodeId: string) => ReadDecision;
  readonly declareCheckpoint: (input: {
    readonly key: string;
    readonly content: string;
    readonly declaredBy: string;
    readonly timestamp?: number;
  }) => ContinuityDeclaration;
  readonly declareSubstitute: (input: {
    readonly key: string;
    readonly substituteKey: string;
    readonly declaredBy: string;
    readonly timestamp?: number;
  }) => ContinuityDeclaration;
  readonly verify: () => ContainmentHealth;
  readonly headDigest: () => string;
  readonly log: () => readonly QuarantineLogEntry[];
  readonly designations: () => readonly Designation[];
  /** Test/support: live membership view used to demonstrate tamper detection. */
  readonly debugMembership: () => Set<string>;
  readonly debugSetHeadDigest: (digest: string) => void;
}
