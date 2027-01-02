/**
 * @cerberus-ai/core — Agentic AI Runtime Security Platform
 *
 * Detects, correlates, and interrupts the Lethal Trifecta attack pattern
 * across all agentic AI systems.
 *
 * Usage:
 *   import { guard } from '@cerberus-ai/core';
 *   const guarded = guard(myToolExecutors, config, outboundTools);
 */

export type {
  TrustLevel,
  TurnId,
  SessionId,
  PrivilegedDataSignal,
  UntrustedTokensSignal,
  ExfiltrationRiskSignal,
  ContaminatedMemorySignal,
  SecretsDetectedSignal,
  InjectionPatternsSignal,
  EncodingDetectedSignal,
  SuspiciousDestinationSignal,
  ToolPoisoningSignal,
  BehavioralDriftSignal,
  LateToolRegisteredSignal,
  InjectionAssistedRegistrationSignal,
  ScopeExpansionSignal,
  ContextOverflowSignal,
  CrossAgentTrifectaSignal,
  ContextContaminationSignal,
  UnauthorizedAgentSpawnSignal,
  ToolDescription,
  ToolPoisoningResult,
  DetectionSignal,
  RiskVector,
  RiskAction,
  RiskAssessment,
  AlertMode,
  UnknownToolPolicy,
  LogDestination,
  StreamingMode,
  ContextScoringMode,
  OverflowAction,
  AlwaysInspectRegions,
  CerberusConfig,
  ApprovalMode,
  ApprovalDecision,
  ApprovalRequest,
  ApprovalConfig,
  IdentityConfig,
  PolicyConfig,
  MemoryDependencyGateConfig,
  ProvenanceSummaryConfig,
  ProvenanceSummaryKind,
  ToolCallContext,
  TurnOrigin,
  TurnOriginInput,
  TurnTrigger,
  ToolExecutionPhase,
  ToolExecutionOutcome,
} from './types/index.js';
export { formatBlockedToolMessage } from './types/execution.js';

export { guard } from './middleware/wrap.js';
export type { GuardResult, MemoryGuardOptions } from './middleware/wrap.js';
export {
  canonicalApprovalJson,
  computeApprovalBindingHash,
  signApprovalDecision,
} from './engine/approval.js';

export { evaluatePolicy, evaluatePolicyAsync } from './policy/pdp.js';
export { inspectOutput } from './policy/inspect-output.js';
export type {
  InspectOutputFinding,
  InspectOutputResult,
  InspectOutputSession,
  InspectOutputOptions,
} from './policy/inspect-output.js';
export {
  DEFAULT_REDACTABLE_ENTITIES,
  luhnValid,
  planArgumentRedaction,
  redactArguments,
} from './policy/redact.js';
export type { RedactionPlan } from './policy/redact.js';
export { resolvePrincipal, PROCESS_LOCAL_PRINCIPAL } from './policy/identity.js';
export {
  isPermissionSubset,
  reduceDelegatedTools,
  DEFAULT_ROOT_PERMISSIONS,
} from './policy/permissions.js';
export {
  inferCapabilityClass,
  resolveCapabilityClass,
  suggestToolCapabilities,
  confirmToolCapabilities,
} from './policy/classify.js';
export { destinationIsAuthorized, parseDestination } from './policy/destination.js';
export { hostIsPrivateOrReserved, ssrfProtectionEnabled } from './policy/ssrf.js';
export {
  argumentNamesFromParameters,
  declareToolPolicy,
  hostAttestedIdentity,
  inferArgumentRole,
  schemaFromToolDefinition,
  schemasFromToolDefinitions,
} from './policy/declare.js';
export type {
  DeclareToolPolicyInput,
  DeclaredToolPolicy,
  ToolDefinitionInput,
} from './policy/declare.js';
export {
  definitionsFromFrameworkTools,
  withFrameworkToolDefinitions,
} from './policy/framework-definitions.js';
export type {
  ToolCapabilityClass,
  PolicyEffect,
  RedactableEntityType,
  RedactionRecord,
  DestinationRedactionRule,
  RedactionConfig,
  SsrfConfig,
  SsrfHostResolver,
  PolicyPreset,
  Principal,
  AgentPermissions,
  IsolationLevel,
  ToolExecutionContract,
  ApprovalFacts,
  PolicyDecision,
} from './policy/types.js';
export { createIsolatedCodeRunner, probeNamespaceIsolation } from './execution/isolation.js';
export type {
  IsolationCapabilities,
  IsolatedRunResult,
  IsolatedCodeRunnerOptions,
} from './execution/isolation.js';
export { creditedIsolation, EXTERNAL_TOOL_ISOLATION_REQUIREMENTS } from './execution/contract.js';
export { CONNECTOR_CATALOG, groupUnknownTools, resolveCatalogSchema } from './policy/catalog.js';
export { DEFAULT_CUSTOMER_VISIBLE_FIELDS } from './policy/customer-self.js';
export type { ToolPolicySchema, ArgumentRole, ToolArgumentSchema } from './policy/schema.js';
export {
  DEFAULT_RUNTIME_LIMITS,
  createMemoryLimitStore,
  resolveRuntimeLimits,
} from './policy/limits.js';
export type {
  RuntimeLimits,
  RuntimeLimitStore,
  LimitConsumeRequest,
  LimitConsumeResult,
  LimitCounters,
} from './policy/limits.js';

// Serializable detection-session snapshot (move a live session between processes).
export {
  SESSION_SNAPSHOT_VERSION,
  SessionSnapshotError,
  parseSessionSnapshot,
} from './engine/session-snapshot.js';
export type {
  SessionSnapshot,
  SerializedDetectionSession,
  SerializedMemoryState,
  SessionSnapshotErrorCode,
} from './engine/session-snapshot.js';

// Zero-config onboarding (spike): auto-wrap + auto-classify + observe-only default.
export { autoGuard } from './middleware/auto-guard.js';
export type { AutoGuardOptions, AutoGuardResult } from './middleware/auto-guard.js';
export {
  classifyTool,
  classifyTools,
  toTrustOverrides,
  toOutboundTools,
  formatClassificationTable,
} from './middleware/auto-classify.js';
export type { ToolRole, ToolClassification } from './middleware/auto-classify.js';

// Opt-in memory trace capture (records real read/write sequences, replayable)
export {
  createTraceRecorder,
  serializeTrace,
  TRACE_FORMAT_VERSION,
} from './middleware/trace-capture.js';
export type {
  MemoryTraceRecorder,
  TraceRecorderOptions,
  CapturedTrace,
  CapturedTraceMeta,
  CapturedMemoryOp,
  CaptureRedactionMode,
  WriteDerivation,
} from './middleware/trace-capture.js';

// Multi-agent delegation graph
export { guardMultiAgent } from './middleware/multi-agent.js';
export type { MultiAgentGuardResult, SpawnAgentResult } from './middleware/multi-agent.js';
export {
  createDelegationGraph,
  addAgent,
  addSignedAgent,
  verifyGraphIntegrity,
  getGraphVerifier,
  getAgentChain,
  isAuthorizedAgent,
  computeContextFingerprint,
  updateAgentRiskState,
  bindGraphVerifier,
  serializeDelegationGraph,
  restoreDelegationGraph,
} from './graph/delegation.js';
export type {
  AgentType,
  RiskState,
  AgentNode,
  DelegationEdge,
  DelegationGraph,
  DelegationGraphOptions,
  EnforcementMode,
  EnforcementLayer,
  EnforcementPosture,
  HumanAck,
  SerializedAgentNode,
  SerializedDelegationEdge,
  SerializedDelegationGraph,
} from './graph/delegation.js';

// Purpose-bound / time-bound authority grants (Track B #3). Pure enforcement
// of a signed manifest's (or delegated edge's) validity window + declarative
// purpose scope, against a caller-injected turn context.
export { enforceGrant, purposeMatches, canonicalGrant, hasGrant } from './graph/authority-grant.js';
export type {
  AuthorityGrant,
  TurnAuthorityContext,
  GrantViolationReason,
  CanonicalGrant,
} from './graph/authority-grant.js';
export { deriveEnforcementPosture } from './graph/enforcement-posture.js';

// Signed-manifest authorization gate (open per-turn authorization).
// The cryptographic signer/verifier primitives + the fail-closed per-turn
// manifest gate. This is the OPEN integrity layer: "no valid signature →
// no state transition". (The paid per-record audit-evidence layer — AL3
// authorship + DSA-PEAS — lives in @cerberus-ai/enterprise.)
export {
  HmacSigner,
  Ed25519Signer,
  Ed25519Verifier,
  getDefaultSigner,
  setDefaultSigner,
  resetDefaultSigner,
} from './crypto/signer.js';
export type {
  SigningAlgorithm,
  Signer,
  Verifier,
  SignerVerifier,
  HmacSignerOptions,
  Ed25519SignerOptions,
  Ed25519VerifierOptions,
} from './crypto/signer.js';
export {
  verifyManifestBeforeTurn,
  enforceManifestGrantsBeforeTurn,
} from './engine/manifest-gate.js';
export type { ManifestSignatureInvalidSignal } from './types/signals.js';
export type { ToolExecutorFn } from './engine/interceptor.js';

// Dynamic tool registration
export { registerToolLate, computeSchemaHash } from './engine/tool-registration.js';
export type { ToolSchema, ToolRegistrationResult } from './engine/tool-registration.js';

// Tool coverage — surface (never silently fail open on) tools guard() is not
// protecting. computeCoverageReport() is also exposed on GuardResult.coverage.
// computeCoverageCommitment() / verifyCoverageCommitment() bind that coverage
// into the signed delegation manifest (the receipt attests what was protected).
export {
  computeCoverageReport,
  formatCoverageWarning,
  computeCoverageCommitment,
  verifyCoverageCommitment,
} from './engine/coverage.js';
export type {
  CoverageReport,
  ToolCoverage,
  UndeclaredCoverage,
  CoverageDeclarationSite,
  CoverageInputs,
} from './engine/coverage.js';

// Context window management
export { analyzeContextWindow, estimateTokens, computeEntropy } from './engine/context-window.js';
export type { ContentSegment, ContextWindowResult } from './engine/context-window.js';

// Standalone MCP tool description scanner
export { scanToolDescriptions } from './classifiers/mcp-scanner.js';

// L4 Memory Contamination Graph exports
export type { MemoryToolConfig } from './layers/l4-memory.js';
// Reusable L4 recording core — feed a read/write into the contamination graph +
// provenance ledger directly (the live framework memory adapter builds on this).
export { previewMemoryWriteDeps, recordMemoryRead, recordMemoryWrite } from './layers/l4-memory.js';
export type { MemoryReadEvent, MemoryWriteEvent, RecordedWrite } from './layers/l4-memory.js';
// Read-relevance (content-derivation) gate helpers (L4 dependency capture).
export {
  tokenize,
  containmentOverlap,
  isDerivationDependency,
  isDerivationDependencyScored,
  tokenOverlapScorer,
  cosineSimilarity,
  createCharNgramEmbedder,
  createEmbeddingRelevanceScorer,
} from './layers/read-relevance.js';
export type { RelevanceScorer, Embedder } from './layers/read-relevance.js';

// Provenance type contracts (the engine interfaces). The durable ledger /
// blast-radius / AL3 / scale *implementations* are licensed and live in
// `@cerberus-ai/enterprise`, not in the open surface.
export type { ContaminationGraph, GraphNode, GraphEdge } from './graph/contamination.js';
export {
  createContaminationGraph,
  serializeContaminationGraph,
  restoreContaminationGraph,
} from './graph/contamination.js';
export type { SerializedContaminationGraph } from './graph/contamination.js';
export type {
  ProvenanceLedger,
  ProvenanceRecord,
  ProvenanceWriteInput,
  ProvenanceEdge,
  TaintAnnotation,
  TaintDisposition,
  LedgerOptions,
} from './graph/ledger.js';
// Open in-memory provenance ledger (the adoption/proof tier) + the integrity
// utilities shared with the durable ledger. The durable SQLite ledger +
// blast-radius B(p) + containment + scale levers + AL3 live in
// `@cerberus-ai/enterprise` and implement this same ProvenanceLedger contract.
export {
  createInMemoryLedger,
  hashContent,
  computeCommitment,
  canonicalDeps,
  parseDeps,
  collectLedgerRecords,
  restoreLedgerRecords,
} from './graph/ledger.js';
export type { AncestorSummary, ProvenanceSummaryParams } from './graph/provenance-summary.js';
// AL3 authorship type contracts (the per-agent signing implementation is paid).
export type { AgentSigner, AgentKeyPair, AgentKeyRegistry } from './graph/authorship.js';

// Runtime-hooks seam — `@cerberus-ai/enterprise` injects the licensed telemetry
// recorder and enforcement-gateway dispatcher through these setters at import
// time. Open default is a no-op (and warns once if the feature is configured
// without the paid package installed).
export {
  setTelemetryRecorder,
  resetTelemetryRecorder,
  hasTelemetryRecorder,
  setEnforcementDispatch,
  resetEnforcementDispatch,
  hasEnforcementDispatch,
} from './engine/runtime-hooks.js';
export type {
  TelemetryToolCallRecord,
  TelemetryRecorder,
  EnforcementDispatchInput,
  EnforcementDispatch,
} from './engine/runtime-hooks.js';

// Intelligence incident envelope (emitted by guard(); analysis is licensed).
export type { IntelligenceIncidentEnvelope } from './types/intelligence.js';
export { buildIntelligenceIncidentEnvelope } from './engine/intelligence-envelope.js';

// Framework adapters
export { guardLangChain } from './adapters/langchain.js';
export type {
  LangChainTool,
  LangChainGuardConfig,
  LangChainGuardResult,
} from './adapters/langchain.js';
export { guardVercelAI } from './adapters/vercel-ai.js';
export type {
  VercelAITool,
  VercelAIToolMap,
  VercelAIGuardConfig,
  VercelAIGuardResult,
} from './adapters/vercel-ai.js';
export { createCerberusGuardrail } from './adapters/openai-agents.js';
export type {
  GuardrailFunctionOutput,
  OpenAIAgentsGuardConfig,
  OpenAIAgentsGuardrailResult,
} from './adapters/openai-agents.js';
export { guardLangGraph, langGraphToolName, loadLangGraphPeer } from './adapters/langgraph.js';
export type {
  LangGraphState,
  LangGraphNode,
  LangGraphGuardConfig,
  LangGraphGuardResult,
} from './adapters/langgraph.js';
export { guardCrewAI, guardCrewAICrew, loadCrewAIPeer } from './adapters/crewai.js';
export type {
  CrewAITool,
  CrewAIToolFn,
  CrewAIToolObject,
  CrewAIGuardConfig,
  CrewAIGuardResult,
  CrewAIAgentSpec,
  CrewAICrewGuardConfig,
  CrewAICrewGuardResult,
} from './adapters/crewai.js';
export { CerberusInterruptError } from './adapters/errors.js';
export { OptionalPeerMissingError } from './adapters/optional-peer.js';
export {
  discoverProject,
  renderDiscoveryMarkdown,
  MISSING_TYPESCRIPT_INTEGRATIONS,
  PYTHON_SDK_INTEGRATIONS,
} from './discover/index.js';
export type {
  DiscoverOptions,
  DiscoveryCallSite,
  DiscoveryCoverage,
  DiscoveryFramework,
  DiscoveryMcpServer,
  DiscoveryReport,
  DiscoveryRiskFlag,
  DiscoveryTool,
} from './discover/index.js';
// Live framework memory adapter — wrap a framework's NATIVE memory store
// (LangGraph BaseStore, a KV cache, a retriever) so its reads/writes feed the
// TTP provenance ledger live, with no guarded tool executors and no
// hand-declared memoryTools. Closes the "deploy → memory auto-traced" gap.
export {
  createMemoryProvenanceTracker,
  guardMemoryStore,
  guardLangGraphStore,
  defaultStoreContent,
  langGraphNodeId,
} from './adapters/memory-store.js';
export {
  createContainmentEngine,
  createMemoryContainmentStore,
  bindAttestationDigest,
  ContainmentError,
  formatQuarantineWithhold,
  MAX_WRITE_DECODE_MS,
} from './containment/index.js';
export type {
  ContainmentEngine,
  ContainmentHealth,
  ContainmentOptions,
  ContainmentStore,
  ContinuityDeclaration,
  Designation,
  DesignationAuthorizer,
  DesignationRequest,
  QuarantineReceipt,
  RecordCriticality,
  ReleaseRequest,
  RootAttestation,
} from './containment/index.js';
export type {
  MemoryProvenanceTracker,
  MemoryProvenanceTrackerOptions,
  MemoryWriteOptions,
  MemoryReadOptions,
  GuardableKVStore,
  StoreMapping,
  GuardableLangGraphStore,
  LangGraphStoreItem,
} from './adapters/memory-store.js';
// Inter-component channel observation adapter — record a value crossing a
// component / agent boundary (Intent, static-field mailbox, message bus) as a
// real ledger dependency edge, feeding the same tracker as the memory adapter.
export { createIpcChannelTracker, ipcChannelNodeId } from './adapters/ipc-channel.js';
export type {
  IpcChannelTracker,
  IpcChannelTrackerOptions,
  IpcSendOptions,
  IpcReceiveOptions,
  IpcUnresolvedCounts,
} from './adapters/ipc-channel.js';

// Runtime channel-identity resolution — the live counterpart to the static
// TaintBench resolver: turn a host's runtime channel event (the component an
// implicit Intent resolved to, the value a dynamic key evaluated to) into a
// stable channel identity and drive the ipc-channel adapter. A SEPARATE live
// surface — it does not move the static analysis number.
export {
  resolveRuntimeChannelIdentity,
  createRuntimeIpcChannelTracker,
} from './adapters/ipc-runtime-identity.js';
export type {
  RuntimeChannelEvent,
  RuntimeIpcChannelTracker,
} from './adapters/ipc-runtime-identity.js';

// ── Licensed (paid-tier) runtime ─────────────────────────────────────────────
// The durable provenance ledger + blast-radius containment, scale levers, AL3
// authorship, the intelligence/Verdict-Weight layer, the enforcement gateway,
// the HTTP proxy, OpenTelemetry, and license/metering are published separately
// as `@cerberus-ai/enterprise`. See ./enterprise.ts for that surface.

// Sanitizing state passed between agents, and the rogue-agent hook.
export { sanitizeHandoff } from './middleware/handoff.js';
export type { HandoffFinding, HandoffOptions, HandoffResult } from './middleware/handoff.js';
export { createRogueAgentHook } from './middleware/rogue-agent.js';
export type {
  RogueAgentEvent,
  RogueAgentOptions,
  RogueAgentHook,
} from './middleware/rogue-agent.js';
export { normalizeForScan, scanForInjection } from './classifiers/injection-scanner.js';
