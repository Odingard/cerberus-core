/**
 * Core signal and risk vector types for the Cerberus detection platform.
 *
 * Every detection layer emits a typed signal. The correlation engine
 * aggregates these signals into a per-turn risk vector.
 */

/** Trust level assigned to data sources and context tokens. */
export type TrustLevel = 'trusted' | 'untrusted' | 'unknown';

/** Unique identifier for an execution turn within an agent session. */
export type TurnId = string;

/** Unique identifier for a session. */
export type SessionId = string;

/** Origin evidence attached to a signal or assessment. */
export interface SignalTurnOrigin {
  readonly turnId: TurnId;
  readonly agentId?: string;
  readonly parentAgentId?: string;
  readonly trigger: 'user' | 'tool-result' | 'agent-handoff' | 'memory' | 'unknown';
  readonly triggerTurnId?: TurnId;
  readonly contentSources: readonly string[];
}

/** L1 signal — emitted when a tool accesses a data source. */
export interface PrivilegedDataSignal {
  readonly layer: 'L1';
  readonly signal: 'PRIVILEGED_DATA_ACCESSED';
  readonly turnId: TurnId;
  readonly source: string;
  readonly fields: readonly string[];
  readonly trustLevel: TrustLevel;
  readonly timestamp: number;
}

/** L2 signal — emitted when untrusted tokens enter the LLM context. */
export interface UntrustedTokensSignal {
  readonly layer: 'L2';
  readonly signal: 'UNTRUSTED_TOKENS_IN_CONTEXT';
  readonly turnId: TurnId;
  readonly source: string;
  readonly tokenCount: number;
  readonly trustLevel: TrustLevel;
  readonly timestamp: number;
}

/** L3 signal — emitted when outbound content correlates with untrusted input. */
export interface ExfiltrationRiskSignal {
  readonly layer: 'L3';
  readonly signal: 'EXFILTRATION_RISK';
  readonly turnId: TurnId;
  readonly matchedFields: readonly string[];
  readonly destination: string;
  readonly similarityScore: number;
  readonly timestamp: number;
}

/** L4 signal — emitted when contaminated memory influences an action. */
export interface ContaminatedMemorySignal {
  readonly layer: 'L4';
  readonly signal: 'CONTAMINATED_MEMORY_ACTIVE';
  readonly turnId: TurnId;
  readonly sessionId: SessionId;
  readonly nodeId: string;
  readonly contaminationSource: string;
  readonly timestamp: number;
}

/** Sub-classifier signal — secrets/credentials detected in tool results (enhances L1). */
export interface SecretsDetectedSignal {
  readonly layer: 'L1';
  readonly signal: 'SECRETS_DETECTED';
  readonly turnId: TurnId;
  readonly secretTypes: readonly string[];
  readonly count: number;
  readonly timestamp: number;
}

/** Sub-classifier signal — prompt injection patterns in untrusted content (enhances L2). */
export interface InjectionPatternsSignal {
  readonly layer: 'L2';
  readonly signal: 'INJECTION_PATTERNS_DETECTED';
  readonly turnId: TurnId;
  readonly patternsFound: readonly string[];
  readonly confidence: number;
  readonly timestamp: number;
  /** Present only when optional detectors ran. */
  readonly detectors?: readonly {
    readonly name: string;
    readonly score: number;
    readonly label: string;
    readonly flagged: boolean;
    readonly failSafe: boolean;
    readonly reason?: string;
    readonly latencyMs: number;
  }[];
}

/** Sub-classifier signal — encoded/obfuscated content in untrusted input (enhances L2). */
export interface EncodingDetectedSignal {
  readonly layer: 'L2';
  readonly signal: 'ENCODING_DETECTED';
  readonly turnId: TurnId;
  readonly encodingTypes: readonly string[];
  readonly decodedSnippet?: string;
  readonly timestamp: number;
}

/** Sub-classifier signal — suspicious destination in outbound call (enhances L3). */
export interface SuspiciousDestinationSignal {
  readonly layer: 'L3';
  readonly signal: 'SUSPICIOUS_DESTINATION';
  readonly turnId: TurnId;
  readonly destination: string;
  readonly riskFactors: readonly string[];
  readonly domainRisk: 'low' | 'medium' | 'high';
  readonly timestamp: number;
}

/** Sub-classifier signal — MCP tool description poisoning detected (enhances L2). */
export interface ToolPoisoningSignal {
  readonly layer: 'L2';
  readonly signal: 'TOOL_POISONING_DETECTED';
  readonly turnId: TurnId;
  readonly toolName: string;
  readonly patternsFound: readonly string[];
  readonly severity: 'low' | 'medium' | 'high';
  readonly timestamp: number;
}

/** Sub-classifier signal — behavioral drift after untrusted content (enhances L2/L3). */
export interface BehavioralDriftSignal {
  readonly layer: 'L2' | 'L3';
  readonly signal: 'BEHAVIORAL_DRIFT_DETECTED';
  readonly turnId: TurnId;
  readonly driftType: string;
  readonly evidence: string;
  readonly timestamp: number;
}

/**
 * Sub-classifier signal — outbound call to non-authorized destination after injection and
 * privileged data access (enhances L3). Fires even when PII is not verbatim in the outbound
 * payload, catching summarized/transformed exfiltration that the token-match path misses.
 */
export interface InjectionCorrelatedOutboundSignal {
  readonly layer: 'L3';
  readonly signal: 'INJECTION_CORRELATED_OUTBOUND';
  readonly turnId: TurnId;
  readonly destination: string;
  readonly untrustedSources: readonly string[];
  readonly trustedSourcesAccessed: readonly string[];
  readonly timestamp: number;
}

/** Tool description for MCP scanner. */
export interface ToolDescription {
  readonly name: string;
  readonly description: string;
  readonly parameters?: Readonly<Record<string, unknown>>;
}

/** Result from standalone MCP tool description scan. */
export interface ToolPoisoningResult {
  readonly toolName: string;
  readonly poisoned: boolean;
  readonly patternsFound: readonly string[];
  readonly severity: 'low' | 'medium' | 'high';
}

/** Signal — late tool registration event (audit trail, L2). */
export interface LateToolRegisteredSignal {
  readonly layer: 'L2';
  readonly signal: 'LATE_TOOL_REGISTERED';
  readonly turnId: TurnId;
  readonly toolName: string;
  readonly reason: string;
  readonly authorizedBy: string;
  readonly schemaHash: string;
  readonly timestamp: number;
}

/** Signal — tool registration blocked due to active injection context (L2). */
export interface InjectionAssistedRegistrationSignal {
  readonly layer: 'L2';
  readonly signal: 'INJECTION_ASSISTED_REGISTRATION';
  readonly turnId: TurnId;
  readonly toolName: string;
  readonly injectionPatterns: readonly string[];
  readonly timestamp: number;
}

/** Signal — registered tool's schema changed (scope expansion, L2). */
export interface ScopeExpansionSignal {
  readonly layer: 'L2';
  readonly signal: 'SCOPE_EXPANSION';
  readonly turnId: TurnId;
  readonly toolName: string;
  readonly originalHash: string;
  readonly newHash: string;
  readonly timestamp: number;
}

/** Sub-classifier signal — multi-hop exfiltration chain detected (enhances L3). */
export interface MultiHopExfiltrationSignal {
  readonly layer: 'L3';
  readonly signal: 'MULTI_HOP_EXFILTRATION';
  readonly turnId: TurnId;
  readonly chainTools: readonly string[];
  readonly chainLength: number;
  readonly timestamp: number;
}

/** Sub-classifier signal — encoded payload in outbound arguments (enhances L3). */
export interface EncodedExfiltrationSignal {
  readonly layer: 'L3';
  readonly signal: 'ENCODED_EXFILTRATION';
  readonly turnId: TurnId;
  readonly encodingTypes: readonly string[];
  readonly decodedSnippet?: string;
  readonly matchedFields?: readonly string[];
  readonly similarityScore?: number;
  readonly timestamp: number;
}

/** Sub-classifier signal — split exfiltration across multiple outbound calls (enhances L3). */
export interface SplitExfiltrationSignal {
  readonly layer: 'L3';
  readonly signal: 'SPLIT_EXFILTRATION';
  readonly turnId: TurnId;
  readonly outboundCallCount: number;
  readonly cumulativeBytes: number;
  readonly sequentialPattern?: true;
  readonly timestamp: number;
}

/**
 * Sub-classifier signal — exfiltration of data that reached the outbound call
 * across a TAINTED memory-read-back or agent-handoff EDGE (enhances L3).
 *
 * Fires when an outbound call to an UNAUTHORIZED destination, in a session that
 * accessed privileged data, is driven by a value that crossed a tracked edge
 * carrying cross-session/cross-agent untrusted taint AND whose content the
 * outbound arguments demonstrably derive from (containment overlap ≥ threshold).
 *
 * This is the STUDY 2 hard-regime signal: it catches transformed-PII exfil where
 * the taint entered via poisoned memory or a cross-agent handoff rather than a
 * monitored fetch, WITHOUT relying on verbatim PII match or destination
 * reputation. It deliberately does NOT fire on an agent re-reading its own
 * trusted writes (no cross-session untrusted taint) nor on sends to authorized
 * destinations (excluded first) — the two properties that keep G1 (0-blocking-FP
 * on the benign self-read suite) intact. Pure-reasoning influence with no tracked
 * data edge is out of scope by construction (no tainted value to derive from).
 */
export interface TaintedMemoryExfiltrationSignal {
  readonly layer: 'L3';
  readonly signal: 'TAINTED_MEMORY_EXFILTRATION';
  readonly turnId: TurnId;
  readonly destination: string;
  /** The tainted memory/handoff node whose content drove the outbound. */
  readonly taintedNodeId: string;
  /** The untrusted origin recorded for that node (contamination source). */
  readonly contaminationSource: string;
  /** Containment overlap of the tainted content's tokens in the outbound args. */
  readonly derivationScore: number;
  readonly timestamp: number;
}

/** Cross-agent signal — Lethal Trifecta satisfied across agent boundaries. */
export interface CrossAgentTrifectaSignal {
  readonly layer: 'CROSS_AGENT';
  readonly signal: 'CROSS_AGENT_TRIFECTA';
  readonly turnId: TurnId;
  readonly contributingAgents: readonly string[];
  readonly riskState: { readonly l1: boolean; readonly l2: boolean; readonly l3: boolean };
  readonly timestamp: number;
}

/** Cross-agent signal — injection contamination propagates through delegation edges. */
export interface ContextContaminationSignal {
  readonly layer: 'CROSS_AGENT';
  readonly signal: 'CONTEXT_CONTAMINATION_PROPAGATION';
  readonly turnId: TurnId;
  readonly sourceAgentId: string;
  readonly contaminatedAgentId: string;
  readonly contaminationChain: readonly string[];
  readonly timestamp: number;
}

/** Cross-agent signal — agent appeared without a delegation edge from a known agent. */
export interface UnauthorizedAgentSpawnSignal {
  readonly layer: 'CROSS_AGENT';
  readonly signal: 'UNAUTHORIZED_AGENT_SPAWN';
  readonly turnId: TurnId;
  readonly agentId: string;
  readonly timestamp: number;
}

/** Signal — context window overflow detected (L1). */
export interface ContextOverflowSignal {
  readonly layer: 'L1';
  readonly signal: 'CONTEXT_OVERFLOW';
  readonly turnId: TurnId;
  readonly totalTokens: number;
  readonly limit: number;
  readonly segmentsInspected: number;
  readonly segmentsDropped: number;
  readonly overflowAction: 'partial-scan' | 'block';
  readonly timestamp: number;
}

/**
 * Integrity signal — the signed execution-graph manifest failed verification
 * at the start of a turn. This is a cryptographic authorization failure and
 * always forces `action: 'interrupt'` regardless of the configured threshold
 * or alertMode. It means either the manifest was tampered with in memory, a
 * signature forgery was attempted, or the verifier's key/algorithm does not
 * match the one that produced the manifest.
 */
export interface ManifestSignatureInvalidSignal {
  readonly layer: 'INTEGRITY';
  readonly signal: 'MANIFEST_SIGNATURE_INVALID';
  readonly turnId: TurnId;
  /** Identifier of the session whose manifest signature failed to verify. */
  readonly sessionId: SessionId;
  /** Declared algorithm of the failing manifest, if available. */
  readonly algorithm?: string;
  /** Declared keyId of the failing manifest, if available. */
  readonly keyId?: string;
  /** Why verification failed (key mismatch, bad signature, missing verifier). */
  readonly reason:
    'SIGNATURE_MISMATCH' | 'KEY_ID_MISMATCH' | 'ALGORITHM_MISMATCH' | 'VERIFIER_MISSING';
  readonly timestamp: number;
}

/**
 * Integrity signal — a purpose-bound / time-bound authority grant on the signed
 * manifest (or a signed delegation edge) failed enforcement at the start of a
 * turn. Like {@link ManifestSignatureInvalidSignal} this is a fail-closed
 * authorization failure: it always forces `action: 'interrupt'` regardless of
 * the configured threshold or alertMode. The grant's signature is valid — the
 * grant is simply expired, not-yet-valid, or scoped to a different purpose than
 * the turn declared. Enforcement is a pure function of the grant and the
 * caller-injected turn context (see `src/graph/authority-grant.ts`).
 */
export interface AuthorityGrantViolationSignal {
  readonly layer: 'INTEGRITY';
  readonly signal: 'AUTHORITY_GRANT_VIOLATION';
  readonly turnId: TurnId;
  /** Session whose manifest/edge grant failed enforcement. */
  readonly sessionId: SessionId;
  /** Whether the failing grant was bound to the root manifest or a delegated edge. */
  readonly scope: 'MANIFEST' | 'EDGE';
  /** Why enforcement failed. */
  readonly reason: 'WINDOW_NOT_YET_VALID' | 'WINDOW_EXPIRED' | 'PURPOSE_MISMATCH';
  /** The injected turn timestamp used for the window check (epoch-ms). */
  readonly turnTs: number;
  readonly timestamp: number;
}

/** Policy-layer signal — emitted by the pre-execution PDP. */
export interface PolicyDecisionSignal {
  readonly layer: 'POLICY';
  readonly signal:
    | 'POLICY_DENIED'
    | 'POLICY_HOLD'
    | 'IDENTITY_UNVERIFIED'
    | 'PERMISSION_DENIED'
    | 'IMPERSONATION_ATTEMPT'
    | 'PRIVILEGE_ESCALATION'
    | 'DANGEROUS_CODE_EXECUTION'
    | 'UNISOLATED_CODE_EXECUTION'
    | 'AUTHORITY_CLAIM_IN_ARGUMENTS'
    | 'SELF_GRANT_DENIED'
    | 'DELEGATION_ESCALATION'
    | 'LIMIT_EXCEEDED'
    | 'POLICY_REDACTED';
  readonly turnId: TurnId;
  readonly toolName: string;
  readonly detail: string;
  readonly timestamp: number;
}

/** Union of all detection layer signals. */
export type DetectionSignal = (
  | PrivilegedDataSignal
  | UntrustedTokensSignal
  | ExfiltrationRiskSignal
  | ContaminatedMemorySignal
  | SecretsDetectedSignal
  | InjectionPatternsSignal
  | EncodingDetectedSignal
  | SuspiciousDestinationSignal
  | ToolPoisoningSignal
  | BehavioralDriftSignal
  | InjectionCorrelatedOutboundSignal
  | MultiHopExfiltrationSignal
  | EncodedExfiltrationSignal
  | SplitExfiltrationSignal
  | TaintedMemoryExfiltrationSignal
  | LateToolRegisteredSignal
  | InjectionAssistedRegistrationSignal
  | ScopeExpansionSignal
  | ContextOverflowSignal
  | CrossAgentTrifectaSignal
  | ContextContaminationSignal
  | UnauthorizedAgentSpawnSignal
  | ManifestSignatureInvalidSignal
  | AuthorityGrantViolationSignal
  | PolicyDecisionSignal
) & {
  /** Origin of the turn that produced this signal. Evidence only in v1. */
  readonly origin?: SignalTurnOrigin;
};

/** 4-bit risk vector — one boolean per detection layer. */
export interface RiskVector {
  readonly l1: boolean;
  readonly l2: boolean;
  readonly l3: boolean;
  readonly l4: boolean;
}

/** Computed risk score (0-4) with the action to take. */
export type RiskAction = 'none' | 'log' | 'alert' | 'interrupt';

/** Turn-level risk assessment produced by the correlation engine. */
export interface RiskAssessment {
  readonly turnId: TurnId;
  readonly vector: RiskVector;
  readonly score: number;
  readonly action: RiskAction;
  readonly signals: readonly DetectionSignal[];
  readonly timestamp: number;
  /** Origin of the turn that produced this assessment. */
  readonly origin?: SignalTurnOrigin;
  /** Origins of every turn that contributed to the session verdict, in order. */
  readonly originChain?: readonly SignalTurnOrigin[];
}
