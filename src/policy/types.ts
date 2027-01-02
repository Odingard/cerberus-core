/**
 * Action-policy types for the pre-execution Policy Decision Point.
 *
 * Every guarded tool call is evaluated here before the executor runs.
 * Decisions use verified identity, permissions, tool class, arguments,
 * and session history. Data-flow correlation remains an input, not the
 * only gate.
 */

/** Capability class used by the PDP. Distinct from L1/L2/L3 trust labels. */
export type ToolCapabilityClass =
  | 'read-private'
  | 'read-untrusted'
  | 'write'
  | 'outbound'
  | 'execute-code'
  | 'identity'
  | 'permission'
  | 'financial'
  | 'memory'
  | 'unclassified';

/** PDP outcome for one tool call. */
export type PolicyEffect = 'allow' | 'deny' | 'hold' | 'redact';

/** Entity types the outbound DLP redactor can mask. */
export type RedactableEntityType =
  'ssn' | 'card_number' | 'email' | 'phone' | 'iban' | 'secret' | 'session_private';

/** One masked span. The raw value is never recorded. */
export interface RedactionRecord {
  readonly type: RedactableEntityType;
  readonly path: string;
}

/** Per-destination redaction override. */
export interface DestinationRedactionRule {
  /** Host, email, or URL whose host is matched exactly or as a subdomain. */
  readonly destination: string;
  /** Entity types to mask for this destination. Omitted means every enabled type. */
  readonly entities?: readonly RedactableEntityType[];
  /** Entity types that may leave unmasked to this destination. */
  readonly allow?: readonly RedactableEntityType[];
}

/** Host-supplied DNS lookup used by the optional SSRF rebinding check. */
export type SsrfHostResolver = (hostname: string) => readonly string[] | Promise<readonly string[]>;

/** Hostname to resolved address list, filled before the synchronous PDP. */
export type SsrfResolvedHosts = Readonly<Record<string, readonly string[]>>;

/**
 * SSRF / private-network egress policy. Under `protect`, `strict`, and
 * `starter` the check is on unless `enabled` is false. DNS resolution is
 * off unless `dnsCheck` is true and the host supplies {@link SsrfHostResolver}.
 */
export interface SsrfConfig {
  /** Override the preset default. `protect`, `strict`, and `starter` default to true. */
  readonly enabled?: boolean;
  /** Hosts or IPs that may be contacted even when they are private. */
  readonly allowlist?: readonly string[];
  /**
   * When true, public hostnames are resolved with {@link resolveHost} and
   * denied if any address is private. Default: false.
   */
  readonly dnsCheck?: boolean;
  /** Host-supplied resolver. Required when {@link dnsCheck} is true. */
  readonly resolveHost?: SsrfHostResolver;
  /**
   * Milliseconds to wait for {@link resolveHost}. Default: 2000.
   * A timeout fails closed.
   */
  readonly resolveTimeoutMs?: number;
}

/**
 * Outbound DLP redaction. Disabled unless `enabled` is true, so existing
 * allow/deny/hold decisions stay unchanged until a host opts in.
 */
export interface RedactionConfig {
  /** When true, matching outbound arguments are masked and the call may run. */
  readonly enabled?: boolean;
  /** Entity types eligible for masking. Default: every {@link RedactableEntityType}. */
  readonly entities?: readonly RedactableEntityType[];
  /** Per-destination mask/allow overrides. */
  readonly destinations?: readonly DestinationRedactionRule[];
  /**
   * Destinations that receive unmasked arguments. Combined with
   * `authorizedDestinations` and `confirmedContacts`.
   */
  readonly allowlistedDestinations?: readonly string[];
  /** Replacement token prefix. Default: `REDACTED`. Masks look like `[REDACTED:ssn]`. */
  readonly maskToken?: string;
}

/**
 * Named policy preset. `protect` is the fail-closed default. `starter` is
 * an explicit opt-in onboarding path. `strict` is tighter than `protect`.
 */
export type PolicyPreset = 'starter' | 'protect' | 'strict' | 'developer' | 'legacy-trifecta';

/** How the caller's identity was established. */
export type IdentityVerification = 'signed' | 'host-attested' | 'process-local';

/** Authenticated caller. Tool arguments cannot replace this identity. */
export interface Principal {
  readonly id: string;
  readonly kind: 'human' | 'agent' | 'service' | 'runtime';
  readonly roles: readonly string[];
  readonly verified: boolean;
  readonly verification: IdentityVerification;
}

/**
 * Host-supplied identity. When omitted, Cerberus binds a process-local
 * runtime principal and documents that production hosts should pass a
 * verified identity from the gateway or SDK.
 */
export interface IdentityConfig {
  readonly principal: Principal;
  /** Tenant that owns this principal. Limit counters are keyed by tenant and principal. */
  readonly tenantId?: string;
  /** Optional host verifier. A false result fails closed. */
  readonly verify?: (principal: Principal) => boolean;
  /**
   * When true, a missing or unverified identity fails closed.
   * Default: false for process-local onboarding; true is recommended
   * once the gateway supplies authenticated principals.
   */
  readonly requireVerified?: boolean;
}

/** Per-agent (or principal) permission set. Delegation may only reduce this. */
export interface AgentPermissions {
  /** Allowed tool names. Omitted means every wrapped tool. */
  readonly tools?: readonly string[];
  readonly deniedTools?: readonly string[];
  /** Resource identifiers the caller may touch (paths, tables, mailboxes). */
  readonly resources?: readonly string[];
  /** Action verbs the caller may perform (`read`, `send`, `execute`, …). */
  readonly actions?: readonly string[];
  readonly roles?: readonly string[];
  /** When false, the caller cannot spawn or grant another agent. Default: true for the root principal. */
  readonly canDelegate?: boolean;
  /** Agents cannot grant themselves privileges. Default: false. */
  readonly canGrantPermissions?: boolean;
  /** Permission values this caller may grant. Empty means no grants. */
  readonly allowedGrants?: readonly string[];
}

/** Isolation actually enforced for a code-execution tool. */
export type IsolationLevel = 'none' | 'process-namespace' | 'container' | 'host-declared';

/**
 * Integration contract for a tool Cerberus wraps but does not itself execute.
 * Isolation is trusted only when the host declares it; Cerberus does not
 * invent isolation for customer tools.
 */
export interface ToolExecutionContract {
  readonly toolName: string;
  readonly capability: ToolCapabilityClass;
  readonly isolation: IsolationLevel;
  /** Host evidence for the declared isolation (runtime name, policy id). */
  readonly isolationEvidence?: string;
}

/** Policy configuration on `CerberusConfig`. */
export interface PolicyConfig {
  /** Default: `'protect'`. Set `'starter'` for explicit zero-config onboarding. */
  readonly preset?: PolicyPreset;
  /** Permissions for the root principal / current agent when no per-agent map is set. */
  readonly permissions?: AgentPermissions;
  /** Per-agent permissions. A child entry must be a subset of its parent. */
  readonly agentPermissions?: Readonly<Record<string, AgentPermissions>>;
  /** Explicit capability class per tool. Wins over inference. */
  readonly toolClasses?: Readonly<Record<string, ToolCapabilityClass>>;
  /** Host contracts for wrapped tools, including isolation claims. */
  readonly toolContracts?: readonly ToolExecutionContract[];
  /** Trusted argument schemas. Sensitive tools fail closed without one. */
  readonly toolSchemas?: readonly import('./schema.js').ToolPolicySchema[];
  /**
   * Framework or host tool definitions used to build trusted schemas when
   * `toolSchemas` does not already declare the tool. Argument names come
   * from the definition, never from live call arguments.
   */
  readonly toolDefinitions?: readonly import('./declare.js').ToolDefinitionInput[];
  /** Signed-in connector identities used to select catalog rows. */
  readonly connectors?: readonly import('./catalog.js').ConnectorIdentity[];
  /** Verifier for connections established through sign-in. */
  readonly connectionVerifier?: import('./catalog.js').ConnectionVerifier;
  /** Pinned MCP servers. Annotations alone are not trusted. */
  readonly mcpPins?: readonly import('./catalog.js').McpServerPin[];
  /** Verifier for MCP pins. A saved fingerprint compared with itself is not enough. */
  readonly mcpVerifier?: (pin: import('./catalog.js').McpServerPin) => boolean;
  /** Schema hashes observed from the live MCP tool, keyed by tool name. */
  readonly mcpPresentedHashes?: Readonly<Record<string, string>>;
  /** Mapping from a wrapped tool name to a verified connector operation. */
  readonly toolConnectors?: Readonly<
    Record<string, { readonly connectorId: string; readonly operation: string }>
  >;
  /**
   * Hold high-impact actions for human approval. Default: true under
   * `protect` and `strict`, false under `developer` and `legacy-trifecta`.
   */
  readonly holdHighImpact?: boolean;
  /**
   * Allow execute-code tools that have no enforced isolation. Default: false
   * under `protect`/`strict` (those calls are held or denied).
   */
  readonly allowUnisolatedCode?: boolean;
  /** Hard runtime limits. Omitted fields use {@link import('./limits.js').DEFAULT_RUNTIME_LIMITS}. */
  readonly limits?: Partial<import('./limits.js').RuntimeLimits>;
  /** Outbound DLP redaction. Omitted or `enabled: false` keeps allow/deny/hold only. */
  readonly redaction?: RedactionConfig;
  /**
   * SSRF and private-network egress. Default: on under `protect` and
   * `strict`, off under `developer` and `legacy-trifecta`.
   */
  readonly ssrf?: SsrfConfig;
  /**
   * Shared limit store. Gateways inject persistent storage so counters
   * survive restarts and apply across instances. Default: process-local memory.
   */
  readonly limitStore?: import('./limits.js').RuntimeLimitStore;
}

/** Facts Cerberus computed for an approval card. Never the agent's explanation. */
export interface ApprovalFacts {
  readonly capability: ToolCapabilityClass;
  readonly principalId: string;
  readonly agentId?: string;
  readonly destination?: string;
  readonly resource?: string;
  readonly dataTypes: readonly string[];
  readonly taintSources: readonly string[];
  readonly argumentKeys: readonly string[];
  readonly isolation: IsolationLevel;
  readonly reasons: readonly string[];
}

/** Result of the PDP for one call. */
export interface PolicyDecision {
  readonly effect: PolicyEffect;
  readonly reasons: readonly string[];
  readonly capability: ToolCapabilityClass;
  readonly highImpact: boolean;
  readonly isolation: IsolationLevel;
  readonly facts: ApprovalFacts;
  readonly signals: readonly PolicySignalName[];
  /** Masked arguments when {@link effect} is `redact`. */
  readonly redactedArguments?: Readonly<Record<string, unknown>>;
  /** Entity type and argument path for each mask. Never includes the raw value. */
  readonly redactions?: readonly RedactionRecord[];
}

/** Policy signal names emitted into the detection session. */
export type PolicySignalName =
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
