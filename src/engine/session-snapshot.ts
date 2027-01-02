/**
 * Serializable detection-session snapshot.
 *
 * `guard().exportState()` produces a JSON-safe payload that a second guard
 * can `importState()` so detection history survives a move between processes.
 * Snapshots are versioned; an unknown version or a malformed payload fails
 * closed and leaves the target session unchanged.
 *
 * Intentionally omitted (process-local or reconstructed at `guard()` time):
 *   - Memory trace recorder.
 *   - Tool coverage report (recomputed from config when `guard()` is created).
 *   - Wrapped executors, config, and callbacks.
 *   - Process-local delegation-graph verifier WeakMap (rebound on import from
 *     `manifestVerifier` or a matching process signer).
 *   - Module-level session-id sequence counter.
 *   - Durable-ledger production features that the open ledger cannot replay
 *     (quarantine annotations, ancestor summaries, declared-derivation edges).
 *     Open in-memory ledger records and the contamination graph ARE included:
 *     dropping them would let a restored session miss an L4 or tainted-edge
 *     block.
 */

import { createHmac, timingSafeEqual } from 'node:crypto';

import { z } from 'zod';

import type { Verifier } from '../crypto/signer.js';
import { getDefaultSigner } from '../crypto/signer.js';
import type { DelegationGraph, SerializedDelegationGraph } from '../graph/delegation.js';
import {
  bindGraphVerifier,
  restoreDelegationGraph,
  serializeDelegationGraph,
} from '../graph/delegation.js';
import type { ContaminationGraph, SerializedContaminationGraph } from '../graph/contamination.js';
import { restoreContaminationGraph, serializeContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger, ProvenanceRecord } from '../graph/ledger.js';
import { collectLedgerRecords, restoreLedgerRecords } from '../graph/ledger.js';
import type { SensitiveEntity } from '../layers/sensitive-entities.js';
import type { TrustedCustomerRecord } from '../policy/customer-self.js';
import type { IntelligenceIncidentEnvelope } from '../types/intelligence.js';
import type { ToolExecutionOutcome } from '../types/execution.js';
import type { DetectionSignal, RiskAssessment } from '../types/signals.js';
import type { TurnOrigin, TurnOriginInput } from '../types/context.js';
import type {
  DetectionSession,
  RegisteredToolEntry,
  ToolRegistrationAuditEntry,
} from './session.js';

/** Current snapshot schema version. Bump when the payload shape changes. */
export const SESSION_SNAPSHOT_VERSION = 2 as const;

/** Why a snapshot was rejected. */
export type SessionSnapshotErrorCode = 'INVALID_SNAPSHOT' | 'INCOMPATIBLE_VERSION';

/** Fail-closed snapshot error. Import never applies a partial payload. */
export class SessionSnapshotError extends Error {
  readonly code: SessionSnapshotErrorCode;

  constructor(code: SessionSnapshotErrorCode, message: string) {
    super(message);
    this.name = 'SessionSnapshotError';
    this.code = code;
  }
}

/** JSON-safe detection session. Sets become arrays; Maps become entry lists. */
export interface SerializedDetectionSession {
  readonly sessionId: string;
  readonly accessedFields: readonly string[];
  readonly privilegedValues: readonly string[];
  readonly sensitiveEntities: readonly SensitiveEntity[];
  readonly trustedSourcesAccessed: readonly string[];
  readonly trustedCustomerRecords?: readonly TrustedCustomerRecord[];
  readonly privateValues?: readonly string[];
  readonly observedMemoryReads: readonly string[];
  readonly observedReadContent: ReadonlyArray<readonly [string, string]>;
  readonly untrustedTokenCount: number;
  readonly untrustedSources: readonly string[];
  readonly untrustedDestinations?: readonly string[];
  readonly observedFetchHosts?: readonly string[];
  readonly recentEgressPayloads?: ReadonlyArray<{ readonly host: string; readonly text: string }>;
  readonly signalsByTurn: ReadonlyArray<readonly [string, readonly DetectionSignal[]]>;
  readonly turnCounter: number;
  readonly detectedSecrets: readonly string[];
  readonly injectionPatternsFound: readonly string[];
  readonly toolCallHistory: ReadonlyArray<{
    readonly toolName: string;
    readonly turnId: string;
    readonly timestamp: number;
  }>;
  readonly outboundBytesByTurn: ReadonlyArray<readonly [string, number]>;
  readonly outboundNumericArgsByTurn: ReadonlyArray<readonly [string, readonly number[]]>;
  readonly registeredTools: ReadonlyArray<readonly [string, RegisteredToolEntry]>;
  readonly toolRegistrationAudit: readonly ToolRegistrationAuditEntry[];
  readonly delegationGraph?: SerializedDelegationGraph;
  readonly currentAgentId?: string;
  readonly originsByTurn: ReadonlyArray<readonly [string, TurnOrigin]>;
  readonly pendingTurnOrigin?: TurnOriginInput;
}

/**
 * Versioned, JSON-safe snapshot of a guard's detection state.
 *
 * `assessments`, `lastOutcome`, and `lastIncident` travel with the session so
 * a restored guard can continue inspection without replaying prior turns.
 */
/** JSON-safe L4 memory state. Present when the exporting guard tracked memory. */
export interface SerializedMemoryState {
  readonly graph: SerializedContaminationGraph;
  readonly ledgerRecords: readonly ProvenanceRecord[];
}

export interface SessionSnapshot {
  readonly version: typeof SESSION_SNAPSHOT_VERSION;
  readonly session: SerializedDetectionSession;
  readonly assessments: readonly RiskAssessment[];
  readonly lastOutcome?: ToolExecutionOutcome;
  readonly lastIncident?: IntelligenceIncidentEnvelope;
  readonly memory?: SerializedMemoryState;
  /** Containment store entries. Present when the exporting guard enabled quarantine. */
  readonly containment?: Readonly<Record<string, string>>;
  /** HMAC-SHA256 of the canonical snapshot body. */
  readonly mac: string;
}

/** Live guard fields captured alongside the detection session. */
export interface GuardSnapshotSource {
  readonly session: DetectionSession;
  readonly assessments: readonly RiskAssessment[];
  readonly lastOutcome: ToolExecutionOutcome | undefined;
  readonly lastIncident: IntelligenceIncidentEnvelope | undefined;
  readonly graph?: ContaminationGraph;
  readonly ledger?: ProvenanceLedger;
  readonly containmentStore?: Readonly<Record<string, string>>;
  readonly snapshotSecret: string;
}

/** Live guard fields restored from a snapshot. */
export interface GuardSnapshotTarget {
  readonly session: DetectionSession;
  readonly assessments: RiskAssessment[];
  setLastOutcome: (outcome: ToolExecutionOutcome | undefined) => void;
  setLastIncident: (incident: IntelligenceIncidentEnvelope | undefined) => void;
  readonly manifestVerifier?: Verifier;
  readonly graph?: ContaminationGraph;
  readonly ledger?: ProvenanceLedger;
  readonly restoreContainment?: (entries: Readonly<Record<string, string>>) => void;
  readonly snapshotSecret: string;
}

const TrustLevelSchema = z.enum(['trusted', 'untrusted', 'unknown']);
const RiskActionSchema = z.enum(['none', 'log', 'alert', 'interrupt']);
const AgentTypeSchema = z.enum(['orchestrator', 'subagent', 'tool_agent']);
const EnforcementModeSchema = z.enum(['record-only', 'flag', 'block']);

const RiskStateSchema = z.strictObject({
  l1: z.boolean(),
  l2: z.boolean(),
  l3: z.boolean(),
});

const RiskVectorSchema = z.strictObject({
  l1: z.boolean(),
  l2: z.boolean(),
  l3: z.boolean(),
  l4: z.boolean(),
});

const AuthorityGrantSchema = z.strictObject({
  notBefore: z.number().optional(),
  notAfter: z.number().optional(),
  purpose: z.array(z.string()).optional(),
});

const SensitiveEntitySchema = z.strictObject({
  type: z.enum([
    'email',
    'ssn',
    'phone',
    'card_number',
    'account_id',
    'routing_number',
    'iban',
    'currency_amount',
    'customer_id',
    'secret',
    'connection_string',
  ]),
  rawValue: z.string(),
  canonicalValue: z.string(),
  confidence: z.enum(['high', 'medium', 'low']),
  sourceTool: z.string().optional(),
  fieldName: z.string().optional(),
  recordScope: z.string().optional(),
  timestamp: z.number().optional(),
});

const TurnOriginSchema = z.strictObject({
  turnId: z.string(),
  agentId: z.string().optional(),
  parentAgentId: z.string().optional(),
  trigger: z.enum(['user', 'tool-result', 'agent-handoff', 'memory', 'unknown']),
  triggerTurnId: z.string().optional(),
  contentSources: z.array(z.string()),
});

const TurnOriginInputSchema = z.strictObject({
  agentId: z.string().optional(),
  parentAgentId: z.string().optional(),
  trigger: z.enum(['user', 'tool-result', 'agent-handoff', 'memory', 'unknown']),
  triggerTurnId: z.string().optional(),
  contentSources: z.array(z.string()),
});

const DetectionSignalCoreSchema = z.discriminatedUnion('signal', [
  z.strictObject({
    layer: z.literal('L1'),
    signal: z.literal('PRIVILEGED_DATA_ACCESSED'),
    turnId: z.string(),
    source: z.string(),
    fields: z.array(z.string()),
    trustLevel: TrustLevelSchema,
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('UNTRUSTED_TOKENS_IN_CONTEXT'),
    turnId: z.string(),
    source: z.string(),
    tokenCount: z.number(),
    trustLevel: TrustLevelSchema,
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('EXFILTRATION_RISK'),
    turnId: z.string(),
    matchedFields: z.array(z.string()),
    destination: z.string(),
    similarityScore: z.number(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L4'),
    signal: z.literal('CONTAMINATED_MEMORY_ACTIVE'),
    turnId: z.string(),
    sessionId: z.string(),
    nodeId: z.string(),
    contaminationSource: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L1'),
    signal: z.literal('SECRETS_DETECTED'),
    turnId: z.string(),
    secretTypes: z.array(z.string()),
    count: z.number(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('INJECTION_PATTERNS_DETECTED'),
    turnId: z.string(),
    patternsFound: z.array(z.string()),
    confidence: z.number(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('ENCODING_DETECTED'),
    turnId: z.string(),
    encodingTypes: z.array(z.string()),
    decodedSnippet: z.string().optional(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('SUSPICIOUS_DESTINATION'),
    turnId: z.string(),
    destination: z.string(),
    riskFactors: z.array(z.string()),
    domainRisk: z.enum(['low', 'medium', 'high']),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('TOOL_POISONING_DETECTED'),
    turnId: z.string(),
    toolName: z.string(),
    patternsFound: z.array(z.string()),
    severity: z.enum(['low', 'medium', 'high']),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.enum(['L2', 'L3']),
    signal: z.literal('BEHAVIORAL_DRIFT_DETECTED'),
    turnId: z.string(),
    driftType: z.string(),
    evidence: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('INJECTION_CORRELATED_OUTBOUND'),
    turnId: z.string(),
    destination: z.string(),
    untrustedSources: z.array(z.string()),
    trustedSourcesAccessed: z.array(z.string()),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('LATE_TOOL_REGISTERED'),
    turnId: z.string(),
    toolName: z.string(),
    reason: z.string(),
    authorizedBy: z.string(),
    schemaHash: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('INJECTION_ASSISTED_REGISTRATION'),
    turnId: z.string(),
    toolName: z.string(),
    injectionPatterns: z.array(z.string()),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L2'),
    signal: z.literal('SCOPE_EXPANSION'),
    turnId: z.string(),
    toolName: z.string(),
    originalHash: z.string(),
    newHash: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('MULTI_HOP_EXFILTRATION'),
    turnId: z.string(),
    chainTools: z.array(z.string()),
    chainLength: z.number(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('ENCODED_EXFILTRATION'),
    turnId: z.string(),
    encodingTypes: z.array(z.string()),
    decodedSnippet: z.string().optional(),
    matchedFields: z.array(z.string()).optional(),
    similarityScore: z.number().optional(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('SPLIT_EXFILTRATION'),
    turnId: z.string(),
    outboundCallCount: z.number(),
    cumulativeBytes: z.number(),
    sequentialPattern: z.literal(true).optional(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L3'),
    signal: z.literal('TAINTED_MEMORY_EXFILTRATION'),
    turnId: z.string(),
    destination: z.string(),
    taintedNodeId: z.string(),
    contaminationSource: z.string(),
    derivationScore: z.number(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('CROSS_AGENT'),
    signal: z.literal('CROSS_AGENT_TRIFECTA'),
    turnId: z.string(),
    contributingAgents: z.array(z.string()),
    riskState: RiskStateSchema,
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('CROSS_AGENT'),
    signal: z.literal('CONTEXT_CONTAMINATION_PROPAGATION'),
    turnId: z.string(),
    sourceAgentId: z.string(),
    contaminatedAgentId: z.string(),
    contaminationChain: z.array(z.string()),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('CROSS_AGENT'),
    signal: z.literal('UNAUTHORIZED_AGENT_SPAWN'),
    turnId: z.string(),
    agentId: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('L1'),
    signal: z.literal('CONTEXT_OVERFLOW'),
    turnId: z.string(),
    totalTokens: z.number(),
    limit: z.number(),
    segmentsInspected: z.number(),
    segmentsDropped: z.number(),
    overflowAction: z.enum(['partial-scan', 'block']),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('INTEGRITY'),
    signal: z.literal('MANIFEST_SIGNATURE_INVALID'),
    turnId: z.string(),
    sessionId: z.string(),
    algorithm: z.string().optional(),
    keyId: z.string().optional(),
    reason: z.enum([
      'SIGNATURE_MISMATCH',
      'KEY_ID_MISMATCH',
      'ALGORITHM_MISMATCH',
      'VERIFIER_MISSING',
    ]),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('INTEGRITY'),
    signal: z.literal('AUTHORITY_GRANT_VIOLATION'),
    turnId: z.string(),
    sessionId: z.string(),
    scope: z.enum(['MANIFEST', 'EDGE']),
    reason: z.enum(['WINDOW_NOT_YET_VALID', 'WINDOW_EXPIRED', 'PURPOSE_MISMATCH']),
    turnTs: z.number(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('POLICY_DENIED'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('POLICY_HOLD'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('IDENTITY_UNVERIFIED'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('PERMISSION_DENIED'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('IMPERSONATION_ATTEMPT'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('PRIVILEGE_ESCALATION'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('DANGEROUS_CODE_EXECUTION'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('UNISOLATED_CODE_EXECUTION'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('AUTHORITY_CLAIM_IN_ARGUMENTS'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('SELF_GRANT_DENIED'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('DELEGATION_ESCALATION'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('LIMIT_EXCEEDED'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
  z.strictObject({
    layer: z.literal('POLICY'),
    signal: z.literal('POLICY_REDACTED'),
    turnId: z.string(),
    toolName: z.string(),
    detail: z.string(),
    timestamp: z.number(),
  }),
]);

const DetectionSignalSchema = z.intersection(
  DetectionSignalCoreSchema,
  z.object({ origin: TurnOriginSchema.optional() }),
);

const RiskAssessmentSchema = z.strictObject({
  turnId: z.string(),
  vector: RiskVectorSchema,
  score: z.number(),
  action: RiskActionSchema,
  signals: z.array(DetectionSignalSchema),
  timestamp: z.number(),
  origin: TurnOriginSchema.optional(),
  originChain: z.array(TurnOriginSchema).optional(),
});

const ToolExecutionOutcomeSchema = z.strictObject({
  turnId: z.string(),
  toolName: z.string(),
  action: RiskActionSchema,
  score: z.number(),
  blocked: z.boolean(),
  executorRan: z.boolean(),
  phase: z.enum(['preflight', 'post-execution', 'context-window']),
  policyEffect: z.enum(['allow', 'deny', 'hold', 'redact']).optional(),
  held: z.boolean().optional(),
  reason: z.string().optional(),
  redactions: z
    .array(
      z.strictObject({
        type: z.enum(['ssn', 'card_number', 'email', 'phone', 'iban', 'secret', 'session_private']),
        path: z.string(),
      }),
    )
    .optional(),
});

const IntelligenceIncidentEnvelopeSchema = z.strictObject({
  incidentId: z.string(),
  sessionId: z.string(),
  turnId: z.string(),
  timestamp: z.number(),
  toolName: z.string(),
  action: RiskActionSchema,
  riskScore: z.number(),
  riskVector: RiskVectorSchema,
  blocked: z.boolean(),
  executorRan: z.boolean(),
  phase: z.enum(['preflight', 'post-execution', 'context-window']),
  signals: z.array(DetectionSignalSchema),
  trustedSources: z.array(z.string()),
  untrustedSources: z.array(z.string()),
  accessedFields: z.array(z.string()),
  outboundDestination: z.string().optional(),
  exfiltrationFields: z.array(z.string()).optional(),
  memoryMarkers: z.array(z.string()).optional(),
  toolSequence: z.array(
    z.strictObject({
      toolName: z.string(),
      turnId: z.string(),
    }),
  ),
});

const SerializedAgentNodeSchema = z.strictObject({
  agentId: z.string(),
  agentType: AgentTypeSchema,
  declaredTools: z.array(z.string()),
  riskState: RiskStateSchema,
  parentAgentId: z.string().optional(),
});

const SerializedDelegationEdgeSchema = z.strictObject({
  fromAgentId: z.string(),
  toAgentId: z.string(),
  contextFingerprint: z.string(),
  riskStateAtHandoff: RiskStateSchema,
  timestamp: z.number(),
  grant: AuthorityGrantSchema.optional(),
  signature: z.string().optional(),
  algorithm: z.string().optional(),
  keyId: z.string().optional(),
});

const EnforcementPostureSchema = z.strictObject({
  L1: EnforcementModeSchema.optional(),
  L2: EnforcementModeSchema.optional(),
  L3: EnforcementModeSchema.optional(),
  L4: EnforcementModeSchema.optional(),
  INTEGRITY: EnforcementModeSchema.optional(),
});

const HumanAckSchema = z.strictObject({
  ackBy: z.string(),
  ackAt: z.number(),
  incidentId: z.string(),
});

const SerializedDelegationGraphSchema = z.strictObject({
  sessionId: z.string(),
  rootAgentId: z.string(),
  nodes: z.array(z.tuple([z.string(), SerializedAgentNodeSchema])),
  edges: z.array(SerializedDelegationEdgeSchema),
  signature: z.string(),
  algorithm: z.string(),
  keyId: z.string(),
  coverageCommitment: z.string(),
  enforcementPosture: EnforcementPostureSchema.optional(),
  humanAck: HumanAckSchema.optional(),
  grant: AuthorityGrantSchema.optional(),
});

const RegisteredToolEntrySchema = z.strictObject({
  toolName: z.string(),
  schemaHash: z.string(),
  registeredAt: z.number(),
  authorizedBy: z.string(),
});

const ToolRegistrationAuditEntrySchema = z.strictObject({
  toolName: z.string(),
  reason: z.string(),
  authorizedBy: z.string(),
  schemaHash: z.string(),
  timestamp: z.number(),
  blocked: z.boolean(),
  blockReason: z.string().optional(),
});

const SerializedDetectionSessionSchema = z.strictObject({
  sessionId: z.string().min(1),
  accessedFields: z.array(z.string()),
  privilegedValues: z.array(z.string()),
  sensitiveEntities: z.array(SensitiveEntitySchema),
  trustedSourcesAccessed: z.array(z.string()),
  trustedCustomerRecords: z
    .array(
      z.strictObject({
        email: z.string(),
        values: z.array(z.string()),
      }),
    )
    .optional(),
  privateValues: z.array(z.string()).optional(),
  observedMemoryReads: z.array(z.string()),
  observedReadContent: z.array(z.tuple([z.string(), z.string()])),
  untrustedTokenCount: z.number().int().nonnegative(),
  untrustedSources: z.array(z.string()),
  untrustedDestinations: z.array(z.string()).optional(),
  observedFetchHosts: z.array(z.string()).optional(),
  recentEgressPayloads: z.array(z.strictObject({ host: z.string(), text: z.string() })).optional(),
  signalsByTurn: z.array(z.tuple([z.string(), z.array(DetectionSignalSchema)])),
  turnCounter: z.number().int().nonnegative(),
  detectedSecrets: z.array(z.string()),
  injectionPatternsFound: z.array(z.string()),
  toolCallHistory: z.array(
    z.strictObject({
      toolName: z.string(),
      turnId: z.string(),
      timestamp: z.number(),
    }),
  ),
  outboundBytesByTurn: z.array(z.tuple([z.string(), z.number()])),
  outboundNumericArgsByTurn: z.array(z.tuple([z.string(), z.array(z.number())])),
  registeredTools: z.array(z.tuple([z.string(), RegisteredToolEntrySchema])),
  toolRegistrationAudit: z.array(ToolRegistrationAuditEntrySchema),
  delegationGraph: SerializedDelegationGraphSchema.optional(),
  currentAgentId: z.string().optional(),
  originsByTurn: z.array(z.tuple([z.string(), TurnOriginSchema])),
  pendingTurnOrigin: TurnOriginInputSchema.optional(),
});

const GraphNodeSchema = z.strictObject({
  nodeId: z.string(),
  trustLevel: TrustLevelSchema,
  sourceSessionId: z.string(),
  source: z.string(),
  contentHash: z.string(),
  timestamp: z.number(),
});

const GraphEdgeSchema = z.strictObject({
  sourceNodeId: z.string(),
  targetNodeId: z.string(),
  sessionId: z.string(),
  timestamp: z.number(),
});

const ProvenanceRecordSchema = z.strictObject({
  nodeId: z.string(),
  sessionId: z.string(),
  trustLevel: TrustLevelSchema,
  source: z.string(),
  contentHash: z.string(),
  timestamp: z.number(),
  deps: z.array(z.string()),
  commitment: z.string(),
  author: z.string().optional(),
  signature: z.string().optional(),
});

const SerializedMemoryStateSchema = z.strictObject({
  graph: z.strictObject({
    nodes: z.array(GraphNodeSchema),
    edges: z.array(GraphEdgeSchema),
  }),
  ledgerRecords: z.array(ProvenanceRecordSchema),
});

const SessionSnapshotSchema = z.strictObject({
  version: z.literal(SESSION_SNAPSHOT_VERSION),
  session: SerializedDetectionSessionSchema,
  assessments: z.array(RiskAssessmentSchema),
  lastOutcome: ToolExecutionOutcomeSchema.optional(),
  lastIncident: IntelligenceIncidentEnvelopeSchema.optional(),
  memory: SerializedMemoryStateSchema.optional(),
  containment: z.record(z.string(), z.string()).optional(),
  mac: z.string().min(1),
});

function sortedStrings(values: Iterable<string>): string[] {
  return [...values].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function sortedEntries<V>(map: Map<string, V>): Array<[string, V]> {
  return [...map.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseJsonInput(input: unknown): unknown {
  if (typeof input !== 'string') {
    return input;
  }
  try {
    return JSON.parse(input) as unknown;
  } catch {
    throw new SessionSnapshotError('INVALID_SNAPSHOT', 'Session snapshot is not valid JSON');
  }
}

function compact<T>(value: T): T {
  if (Array.isArray(value)) {
    const items: unknown[] = value;
    return items.map((entry) => compact(entry)) as T;
  }
  if (!isRecord(value)) {
    return value;
  }
  const out: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (entry !== undefined) {
      out[key] = compact(entry);
    }
  }
  return out as T;
}

function uniqueOrThrow(values: readonly string[], label: string): void {
  const seen = new Set<string>();
  for (const value of values) {
    if (seen.has(value)) {
      throw new SessionSnapshotError(
        'INVALID_SNAPSHOT',
        `Session snapshot has duplicate ${label}: ${value}`,
      );
    }
    seen.add(value);
  }
}

function uniqueEntryKeysOrThrow(
  entries: ReadonlyArray<readonly [string, unknown]>,
  label: string,
): void {
  uniqueOrThrow(
    entries.map(([key]) => key),
    label,
  );
}

function assertSnapshotSemantics(snapshot: SessionSnapshot): void {
  const { session } = snapshot;
  uniqueOrThrow(session.accessedFields, 'accessed field');
  uniqueOrThrow(session.privilegedValues, 'privileged value');
  uniqueOrThrow(session.trustedSourcesAccessed, 'trusted source');
  uniqueOrThrow(session.observedMemoryReads, 'observed memory read');
  uniqueOrThrow(session.untrustedSources, 'untrusted source');
  uniqueOrThrow(session.untrustedDestinations ?? [], 'untrusted destination');
  uniqueOrThrow(session.observedFetchHosts ?? [], 'observed fetch host');
  uniqueOrThrow(session.detectedSecrets, 'detected secret');
  uniqueOrThrow(session.injectionPatternsFound, 'injection pattern');
  uniqueEntryKeysOrThrow(session.observedReadContent, 'observed read content key');
  uniqueEntryKeysOrThrow(session.signalsByTurn, 'signalsByTurn key');
  uniqueEntryKeysOrThrow(session.outboundBytesByTurn, 'outboundBytesByTurn key');
  uniqueEntryKeysOrThrow(session.outboundNumericArgsByTurn, 'outboundNumericArgsByTurn key');
  uniqueEntryKeysOrThrow(session.registeredTools, 'registered tool');

  if (session.currentAgentId !== undefined && session.delegationGraph === undefined) {
    throw new SessionSnapshotError(
      'INVALID_SNAPSHOT',
      'Session snapshot has currentAgentId without a delegation graph',
    );
  }

  if (session.delegationGraph !== undefined) {
    const graph = session.delegationGraph;
    if (graph.sessionId !== session.sessionId) {
      throw new SessionSnapshotError(
        'INVALID_SNAPSHOT',
        'Delegation graph sessionId does not match the session',
      );
    }
    uniqueEntryKeysOrThrow(graph.nodes, 'delegation graph node');
    const nodeIds = new Set(graph.nodes.map(([agentId]) => agentId));
    if (!nodeIds.has(graph.rootAgentId)) {
      throw new SessionSnapshotError(
        'INVALID_SNAPSHOT',
        'Delegation graph is missing its root agent node',
      );
    }
    for (const [agentId, node] of graph.nodes) {
      if (node.agentId !== agentId) {
        throw new SessionSnapshotError(
          'INVALID_SNAPSHOT',
          `Delegation graph node key '${agentId}' does not match agentId '${node.agentId}'`,
        );
      }
      if (node.parentAgentId !== undefined && !nodeIds.has(node.parentAgentId)) {
        throw new SessionSnapshotError(
          'INVALID_SNAPSHOT',
          `Delegation graph node '${agentId}' names a missing parent`,
        );
      }
    }
    for (const edge of graph.edges) {
      if (!nodeIds.has(edge.fromAgentId) || !nodeIds.has(edge.toAgentId)) {
        throw new SessionSnapshotError(
          'INVALID_SNAPSHOT',
          'Delegation graph edge references a missing agent',
        );
      }
    }
    if (session.currentAgentId !== undefined && !nodeIds.has(session.currentAgentId)) {
      throw new SessionSnapshotError(
        'INVALID_SNAPSHOT',
        `currentAgentId '${session.currentAgentId}' is not in the delegation graph`,
      );
    }
  }
}

function replaceSet(target: Set<string>, values: readonly string[]): void {
  target.clear();
  for (const value of values) {
    target.add(value);
  }
}

function replaceMap<V>(target: Map<string, V>, entries: ReadonlyArray<readonly [string, V]>): void {
  target.clear();
  for (const [key, value] of entries) {
    target.set(key, value);
  }
}

function cloneSignal(signal: DetectionSignal): DetectionSignal {
  return compact(structuredClone(signal));
}

/** Serialize a live detection session into a JSON-safe payload. */
export function serializeDetectionSession(session: DetectionSession): SerializedDetectionSession {
  return {
    sessionId: session.sessionId,
    accessedFields: sortedStrings(session.accessedFields),
    privilegedValues: sortedStrings(session.privilegedValues),
    sensitiveEntities: session.sensitiveEntities.map((entity) => compact({ ...entity })),
    trustedSourcesAccessed: sortedStrings(session.trustedSourcesAccessed),
    trustedCustomerRecords: session.trustedCustomerRecords.map((record) => ({
      email: record.email,
      values: [...record.values],
    })),
    privateValues: sortedStrings(session.privateValues),
    observedMemoryReads: sortedStrings(session.observedMemoryReads),
    observedReadContent: sortedEntries(session.observedReadContent),
    untrustedTokenCount: session.untrustedTokenCount,
    untrustedSources: sortedStrings(session.untrustedSources),
    untrustedDestinations: sortedStrings(session.untrustedDestinations),
    observedFetchHosts: sortedStrings(session.observedFetchHosts),
    recentEgressPayloads: session.recentEgressPayloads.map((entry) => ({ ...entry })),
    signalsByTurn: sortedEntries(session.signalsByTurn).map(([turnId, signals]) => [
      turnId,
      signals.map(cloneSignal),
    ]),
    turnCounter: session.turnCounter,
    detectedSecrets: sortedStrings(session.detectedSecrets),
    injectionPatternsFound: sortedStrings(session.injectionPatternsFound),
    toolCallHistory: session.toolCallHistory.map((entry) => ({ ...entry })),
    outboundBytesByTurn: sortedEntries(session.outboundBytesByTurn),
    outboundNumericArgsByTurn: sortedEntries(session.outboundNumericArgsByTurn).map(
      ([turnId, values]) => [turnId, [...values]],
    ),
    registeredTools: sortedEntries(session.registeredTools).map(([name, entry]) => [
      name,
      { ...entry },
    ]),
    toolRegistrationAudit: session.toolRegistrationAudit.map((entry) => compact({ ...entry })),
    ...(session.delegationGraph !== undefined
      ? { delegationGraph: serializeDelegationGraph(session.delegationGraph) }
      : {}),
    ...(session.currentAgentId !== undefined ? { currentAgentId: session.currentAgentId } : {}),
    originsByTurn: sortedEntries(session.originsByTurn).map(([turnId, origin]) => [
      turnId,
      compact({ ...origin, contentSources: [...origin.contentSources] }),
    ]),
    ...(session.pendingTurnOrigin !== undefined
      ? {
          pendingTurnOrigin: compact({
            ...session.pendingTurnOrigin,
            contentSources: [...session.pendingTurnOrigin.contentSources],
          }),
        }
      : {}),
  };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => canonicalize(entry));
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined) {
        out[key] = canonicalize(entry);
      }
    }
    return out;
  }
  return value;
}

function canonicalSnapshotBody(snapshot: Omit<SessionSnapshot, 'mac'>): string {
  return JSON.stringify(canonicalize(snapshot));
}

function computeSnapshotMac(secret: string, body: Omit<SessionSnapshot, 'mac'>): string {
  return createHmac('sha256', secret).update(canonicalSnapshotBody(body), 'utf8').digest('hex');
}

function macEquals(left: string, right: string): boolean {
  const a = Buffer.from(left, 'hex');
  const b = Buffer.from(right, 'hex');
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}

/** Build a versioned snapshot from a live guard. */
export function exportSessionSnapshot(source: GuardSnapshotSource): SessionSnapshot {
  const body = {
    version: SESSION_SNAPSHOT_VERSION,
    session: serializeDetectionSession(source.session),
    assessments: source.assessments.map((assessment) =>
      compact({
        ...assessment,
        vector: { ...assessment.vector },
        signals: assessment.signals.map(cloneSignal),
      }),
    ),
    ...(source.lastOutcome !== undefined ? { lastOutcome: { ...source.lastOutcome } } : {}),
    ...(source.lastIncident !== undefined
      ? {
          lastIncident: compact({
            ...source.lastIncident,
            riskVector: { ...source.lastIncident.riskVector },
            signals: source.lastIncident.signals.map(cloneSignal),
            trustedSources: [...source.lastIncident.trustedSources],
            untrustedSources: [...source.lastIncident.untrustedSources],
            accessedFields: [...source.lastIncident.accessedFields],
            toolSequence: source.lastIncident.toolSequence.map((step) => ({ ...step })),
            ...(source.lastIncident.exfiltrationFields !== undefined
              ? { exfiltrationFields: [...source.lastIncident.exfiltrationFields] }
              : {}),
            ...(source.lastIncident.memoryMarkers !== undefined
              ? { memoryMarkers: [...source.lastIncident.memoryMarkers] }
              : {}),
          }),
        }
      : {}),
    ...(source.graph !== undefined && source.ledger !== undefined
      ? {
          memory: {
            graph: serializeContaminationGraph(source.graph),
            ledgerRecords: collectLedgerRecords(
              source.ledger,
              source.graph.getNodes().map((node) => node.nodeId),
            ),
          },
        }
      : {}),
    ...(source.containmentStore !== undefined ? { containment: source.containmentStore } : {}),
  };
  return {
    ...body,
    mac: computeSnapshotMac(source.snapshotSecret, body),
  };
}

/**
 * Parse and validate a snapshot. Accepts a JSON string or a parsed value.
 * Throws {@link SessionSnapshotError} on incompatible or invalid input.
 */
export function parseSessionSnapshot(input: unknown): SessionSnapshot {
  const raw = parseJsonInput(input);
  if (!isRecord(raw)) {
    throw new SessionSnapshotError('INVALID_SNAPSHOT', 'Session snapshot must be an object');
  }
  if (raw['version'] !== SESSION_SNAPSHOT_VERSION) {
    throw new SessionSnapshotError(
      'INCOMPATIBLE_VERSION',
      `Unsupported session snapshot version: ${String(raw['version'])}`,
    );
  }

  const parsed = SessionSnapshotSchema.safeParse(raw);
  if (!parsed.success) {
    throw new SessionSnapshotError(
      'INVALID_SNAPSHOT',
      `Session snapshot failed validation: ${parsed.error.issues[0]?.message ?? 'invalid payload'}`,
    );
  }

  const snapshot = compact(parsed.data) as SessionSnapshot;
  assertSnapshotSemantics(snapshot);
  return snapshot;
}

function resolveRestoreVerifier(
  graph: DelegationGraph,
  manifestVerifier: Verifier | undefined,
): Verifier | undefined {
  if (manifestVerifier !== undefined) {
    return manifestVerifier;
  }
  const fallback = getDefaultSigner();
  if (fallback.algorithm === graph.algorithm && fallback.keyId === graph.keyId) {
    return fallback;
  }
  return undefined;
}

function applySerializedSession(
  session: DetectionSession,
  serialized: SerializedDetectionSession,
  manifestVerifier: Verifier | undefined,
): void {
  session.sessionId = serialized.sessionId;
  replaceSet(session.accessedFields, serialized.accessedFields);
  replaceSet(session.privilegedValues, serialized.privilegedValues);
  session.sensitiveEntities.length = 0;
  session.sensitiveEntities.push(
    ...serialized.sensitiveEntities.map((entity) => compact({ ...entity })),
  );
  replaceSet(session.trustedSourcesAccessed, serialized.trustedSourcesAccessed);
  session.trustedCustomerRecords.length = 0;
  session.trustedCustomerRecords.push(...(serialized.trustedCustomerRecords ?? []));
  replaceSet(session.privateValues, serialized.privateValues ?? []);
  replaceSet(session.observedMemoryReads, serialized.observedMemoryReads);
  replaceMap(
    session.observedReadContent,
    serialized.observedReadContent.map(([nodeId, content]) => [nodeId, content]),
  );
  session.untrustedTokenCount = serialized.untrustedTokenCount;
  replaceSet(session.untrustedSources, serialized.untrustedSources);
  replaceSet(session.untrustedDestinations, serialized.untrustedDestinations ?? []);
  replaceSet(session.observedFetchHosts, serialized.observedFetchHosts ?? []);
  session.recentEgressPayloads.length = 0;
  session.recentEgressPayloads.push(
    ...(serialized.recentEgressPayloads ?? []).map((entry) => ({ ...entry })),
  );
  replaceMap(
    session.signalsByTurn,
    serialized.signalsByTurn.map(([turnId, signals]) => [turnId, signals.map(cloneSignal)]),
  );
  session.turnCounter = serialized.turnCounter;
  replaceSet(session.detectedSecrets, serialized.detectedSecrets);
  replaceSet(session.injectionPatternsFound, serialized.injectionPatternsFound);
  session.toolCallHistory.length = 0;
  session.toolCallHistory.push(...serialized.toolCallHistory.map((entry) => ({ ...entry })));
  replaceMap(
    session.outboundBytesByTurn,
    serialized.outboundBytesByTurn.map(([turnId, bytes]) => [turnId, bytes]),
  );
  replaceMap(
    session.outboundNumericArgsByTurn,
    serialized.outboundNumericArgsByTurn.map(([turnId, values]) => [turnId, [...values]]),
  );
  replaceMap(
    session.registeredTools,
    serialized.registeredTools.map(([name, entry]) => [name, { ...entry }]),
  );
  session.toolRegistrationAudit.length = 0;
  session.toolRegistrationAudit.push(
    ...serialized.toolRegistrationAudit.map((entry) => compact({ ...entry })),
  );

  if (serialized.delegationGraph !== undefined) {
    const graph = restoreDelegationGraph(serialized.delegationGraph);
    const verifier = resolveRestoreVerifier(graph, manifestVerifier);
    if (verifier !== undefined) {
      bindGraphVerifier(graph, verifier);
    }
    session.delegationGraph = graph;
  } else {
    delete session.delegationGraph;
  }

  if (serialized.currentAgentId !== undefined) {
    session.currentAgentId = serialized.currentAgentId;
  } else {
    delete session.currentAgentId;
  }

  replaceMap(
    session.originsByTurn,
    serialized.originsByTurn.map(([turnId, origin]) => [
      turnId,
      compact({ ...origin, contentSources: [...origin.contentSources] }),
    ]),
  );
  if (serialized.pendingTurnOrigin !== undefined) {
    session.pendingTurnOrigin = compact({
      ...serialized.pendingTurnOrigin,
      contentSources: [...serialized.pendingTurnOrigin.contentSources],
    });
  } else {
    delete session.pendingTurnOrigin;
  }
  delete session.currentTurnOrigin;
}

/**
 * Validate `input` and restore it into `target`. On failure the target is
 * left unchanged.
 */
export function importSessionSnapshot(target: GuardSnapshotTarget, input: unknown): void {
  const snapshot = parseSessionSnapshot(input);
  const { mac, ...body } = snapshot;
  const expected = computeSnapshotMac(target.snapshotSecret, body);
  if (!macEquals(mac, expected)) {
    throw new SessionSnapshotError('INVALID_SNAPSHOT', 'Session snapshot signature is invalid');
  }
  if (target.session.turnCounter > 0 && snapshot.session.turnCounter < target.session.turnCounter) {
    throw new SessionSnapshotError(
      'INVALID_SNAPSHOT',
      'Session snapshot would roll back an active session',
    );
  }
  if (
    snapshot.memory !== undefined &&
    (target.graph === undefined || target.ledger === undefined)
  ) {
    throw new SessionSnapshotError(
      'INVALID_SNAPSHOT',
      'Session snapshot includes L4 memory state, but the target guard is not tracking memory',
    );
  }
  applySerializedSession(target.session, snapshot.session, target.manifestVerifier);
  if (snapshot.memory !== undefined && target.graph !== undefined && target.ledger !== undefined) {
    restoreContaminationGraph(target.graph, snapshot.memory.graph);
    restoreLedgerRecords(target.ledger, snapshot.memory.ledgerRecords);
  }
  if (snapshot.containment !== undefined) {
    if (target.restoreContainment === undefined) {
      throw new SessionSnapshotError(
        'INVALID_SNAPSHOT',
        'Session snapshot includes containment state, but the target guard has containment off',
      );
    }
    target.restoreContainment(snapshot.containment);
  }
  target.assessments.length = 0;
  target.assessments.push(
    ...snapshot.assessments.map((assessment) =>
      compact({
        ...assessment,
        vector: { ...assessment.vector },
        signals: assessment.signals.map(cloneSignal),
      }),
    ),
  );
  target.setLastOutcome(snapshot.lastOutcome);
  target.setLastIncident(snapshot.lastIncident);
}
