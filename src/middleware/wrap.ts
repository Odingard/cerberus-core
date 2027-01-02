/**
 * Developer-facing API — cerberus.guard() entry point.
 *
 * Wraps tool executors with the Cerberus detection pipeline.
 * Each tool call passes through L1, L2, L3, and the Correlation Engine.
 * The guard function manages session state and assessment collection.
 */

import type { CerberusConfig } from '../types/config.js';
import type { RiskAssessment } from '../types/signals.js';
import type { ToolExecutionOutcome } from '../types/execution.js';
import type { IntelligenceIncidentEnvelope } from '../types/intelligence.js';
import type { DetectionSession } from '../engine/session.js';
import {
  createSession,
  resetSession,
  checkpointScope,
  setPendingTurnOrigin,
} from '../engine/session.js';
import type { TurnOriginInput } from '../types/context.js';
import { interceptToolCall } from '../engine/interceptor.js';
import type { RawToolExecutorFn, ToolExecutorFn } from '../engine/interceptor.js';
import { validateCerberusConfig } from '../engine/config-validation.js';
import { buildIntelligenceIncidentEnvelope } from '../engine/intelligence-envelope.js';
import type { MemoryToolConfig } from '../layers/l4-memory.js';
import type { MemoryTraceRecorder } from './trace-capture.js';
import type { ContaminationGraph } from '../graph/contamination.js';
import { createContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import { createInMemoryLedger } from '../graph/ledger.js';
import type { ToolSchema, ToolRegistrationResult } from '../engine/tool-registration.js';
import { registerToolLate } from '../engine/tool-registration.js';
import type { CoverageReport } from '../engine/coverage.js';
import { computeCoverageReport, formatCoverageWarning } from '../engine/coverage.js';
import type { SessionSnapshot } from '../engine/session-snapshot.js';
import { exportSessionSnapshot, importSessionSnapshot } from '../engine/session-snapshot.js';
import { createApprovalRuntime } from '../engine/approval.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolveCapabilityClass } from '../policy/classify.js';
import { resolveToolSchema } from '../policy/resolve-schema.js';
import { inspectOutput } from '../policy/inspect-output.js';
import type { InspectOutputResult } from '../policy/inspect-output.js';
import { createContainmentEngine } from '../containment/engine.js';
import type {
  ContainmentEngine,
  ContainmentStore,
  DesignationAuthorizer,
  RootAttestation,
} from '../containment/types.js';

function resolveSnapshotSecret(config: CerberusConfig): string {
  if (config.snapshotSecret !== undefined && config.snapshotSecret.length > 0) {
    return config.snapshotSecret;
  }
  const envSecret = process.env['CERBERUS_SNAPSHOT_SECRET'];
  if (envSecret !== undefined && envSecret.length > 0) {
    return envSecret;
  }
  if (config.snapshotSecretPath !== undefined && config.snapshotSecretPath.length > 0) {
    if (existsSync(config.snapshotSecretPath)) {
      return readFileSync(config.snapshotSecretPath, 'utf8').trim();
    }
    const created = randomBytes(32).toString('hex');
    writeFileSync(config.snapshotSecretPath, created, { mode: 0o600 });
    return created;
  }
  return '';
}

function requireSnapshotSecret(secret: string): string {
  if (secret.length === 0) {
    throw new Error(
      '[Cerberus] snapshotSecret, snapshotSecretPath, or CERBERUS_SNAPSHOT_SECRET is required to export or import session state.',
    );
  }
  return secret;
}

/** Options for L4 memory contamination tracking. */
export interface MemoryGuardOptions {
  /** Memory tool configurations (which tools are memory reads/writes). */
  readonly memoryTools?: readonly MemoryToolConfig[];
  /**
   * Path for a durable SQLite provenance ledger. Honored only when a durable
   * ledger is injected via {@link MemoryGuardOptions.ledger}; the basic
   * in-memory open ledger has no persistence and ignores it.
   */
  readonly dbPath?: string;
  /**
   * Inject a provenance ledger implementation (dependency inversion). Omitted ⇒
   * the basic in-memory open ledger (append-only provenance + in-session taint).
   * A paid deployment injects the durable SQLite ledger from
   * `@cerberus-ai/enterprise` (durable persistence, blast-radius B(p),
   * containment, the provenance-summary scale lever, and AL3 authorship).
   */
  readonly ledger?: ProvenanceLedger;
  /**
   * Opt-in trace recorder. When present, the guard captures the ordered
   * read/write/reset memory ops of this session in a replayable format (write
   * content is redacted by the recorder). Independent of `memoryTracking`:
   * capture works even with detection off, and is zero-cost when omitted.
   */
  readonly recorder?: MemoryTraceRecorder;
  /**
   * Opt-in memory containment. Omitted or any mode other than `'quarantine'`
   * leaves L4 behavior unchanged. When `'quarantine'`, an L4 hit designates
   * the seed, quarantines its descendants, and blocks only those reads.
   */
  readonly containment?: {
    readonly mode: 'quarantine';
    readonly store?: ContainmentStore;
    readonly authorizer?: DesignationAuthorizer;
    /**
     * Host callback that mints a per-write attestation bound to the key and
     * content. A static host-wide attestation is not accepted.
     */
    readonly attestWrite?: (nodeId: string, content: string) => RootAttestation | undefined;
    /** Per-write content-match budget in milliseconds. Default 2000. */
    readonly decodeBudgetMs?: number;
    /** Clock used for the write budget. Defaults to `Date.now`. */
    readonly now?: () => number;
  };
}

/** The result of calling guard(): wrapped executors + session handle. */
export interface GuardResult {
  /** Wrapped tool executors with detection middleware. */
  readonly executors: Record<string, ToolExecutorFn>;
  /** Session handle for inspection (reading signals, assessments). */
  readonly session: DetectionSession;
  /** All risk assessments produced during the session. */
  readonly assessments: readonly RiskAssessment[];
  /** Structured metadata for the most recent guarded tool invocation. */
  readonly getLastOutcome: () => ToolExecutionOutcome | undefined;
  /**
   * Outcome of the guarded call currently running in this async context.
   * Adapters must invoke the executor inside {@link GuardResult.runCall}.
   */
  readonly getCallOutcome: () => ToolExecutionOutcome | undefined;
  /** Run one guarded call and keep its outcome attached to that call. */
  readonly runCall: <T>(fn: () => Promise<T>) => Promise<T>;
  /** Structured incident envelope for the most recent guarded invocation. */
  readonly getLastIncident: () => IntelligenceIncidentEnvelope | undefined;
  /**
   * Reset the session state and assessments for reuse between runs. Graph/ledger
   * persist (cross-session). Rotates the sessionId for L4 cross-session
   * detection.
   *
   * `carriedReads` (optional) — the cross-session carry-channel hand-off
   * (Spec B): node IDs carried across the reset in context (summary injection,
   * orchestrator-passed state) that an instrumented channel recorded. They
   * SEED the rotated scope's observed reads so post-reset writes can anchor the
   * carried dependency edges — closing the carried-but-unread recall gap.
   * Omitted = the uninstrumented baseline (carried deps stay missed); a
   * genuinely untracked channel hands off nothing and is the documented
   * residual. The sessionId always rotates regardless.
   */
  readonly reset: (carriedReads?: Iterable<string>) => void;
  /**
   * Frontier checkpoint: clear ONLY the observed-read scope (a mini-reset of
   * the L4 dependency window) without rotating the sessionId or clearing any
   * other state. The §5.2 scope-window lever for bounding containment-DoS
   * blast: writes past the checkpoint can no longer claim reads from before it.
   */
  readonly checkpoint: () => void;
  /** Contamination graph (present when memoryTracking is enabled). */
  readonly graph?: ContaminationGraph;
  /** Provenance ledger (present when memoryTracking is enabled). */
  readonly ledger?: ProvenanceLedger;
  /** Containment engine (present when memory containment is opted in). */
  readonly containment?: ContainmentEngine;
  /**
   * Tool coverage report for this guard() invocation: per-tool L1/L3/L4
   * coverage, the tools declared in config but never wrapped (their protection
   * silently never runs), and the wrapped tools left at default `unknown`
   * trust. Assert on `coverage.hasUnwrappedDeclarations` in deployment checks.
   */
  readonly coverage: CoverageReport;
  /** Tear down all resources (close DB, clear graph). Call when done. */
  readonly destroy: () => void;
  /**
   * Register a tool at runtime with security checks.
   * Blocks if injection patterns are active in the session.
   * Detects schema expansion if a tool's schema changes after registration.
   */
  readonly registerTool: (
    tool: ToolSchema,
    reason: string,
    authorizedBy: string,
  ) => ToolRegistrationResult;
  /**
   * Export a versioned, JSON-safe snapshot of detection session state,
   * signal history, turn counter, assessments, and the delegation graph
   * when present. L4 graph/ledger objects are omitted; see
   * `src/engine/session-snapshot.ts`.
   */
  readonly exportState: () => SessionSnapshot;
  /**
   * Restore a snapshot produced by {@link GuardResult.exportState} into this
   * guard. Accepts the object or its JSON string. Throws
   * {@link SessionSnapshotError} and leaves this guard unchanged when the
   * payload is incompatible or invalid.
   */
  readonly importState: (snapshot: unknown) => void;
  /**
   * Set the origin recorded for the next turn. Omitted origin is stored as
   * `unknown` and does not change the verdict.
   */
  readonly setTurnOrigin: (origin: TurnOriginInput) => void;
  /**
   * Inspect the agent's final answer. Strips URLs and markdown images/links
   * that carry session private values or point at non-allowlisted hosts.
   */
  readonly inspectOutput: (text: string) => InspectOutputResult;
}

/**
 * Wrap tool executors with Cerberus detection middleware.
 *
 * @param executors - Map of tool name to executor function
 * @param config - Cerberus configuration (alertMode, threshold, trustOverrides, etc.)
 * @param outboundTools - Names of tools that send data externally (for L3 detection)
 * @param memoryOptions - Optional L4 memory contamination tracking configuration
 * @returns GuardResult with wrapped executors and session handle
 *
 * @example
 * ```typescript
 * const guarded = guard(myToolExecutors, {
 *   alertMode: 'interrupt',
 *   memoryTracking: true,
 *   trustOverrides: [
 *     { toolName: 'readDatabase', trustLevel: 'trusted' },
 *     { toolName: 'fetchUrl', trustLevel: 'untrusted' },
 *   ],
 *   threshold: 3,
 * }, ['sendEmail', 'postWebhook'], {
 *   memoryTools: [
 *     { toolName: 'writeMemory', operation: 'write' },
 *     { toolName: 'readMemory', operation: 'read' },
 *   ],
 * });
 * ```
 */
export function guard(
  executors: Record<string, RawToolExecutorFn>,
  config: CerberusConfig,
  outboundTools: readonly string[],
  memoryOptions?: MemoryGuardOptions,
): GuardResult {
  validateCerberusConfig(config, {
    outboundTools,
    memoryTools: memoryOptions?.memoryTools ?? [],
    wrappedTools: Object.keys(executors),
  });

  // Surface tool coverage gaps before wrapping: a tool name declared in
  // trustOverrides / outboundTools / memoryTools with no matching executor has
  // its declared protection silently skipped. Never fail open silently — warn
  // loudly (default) or throw (strictCoverage).
  const coverage = computeCoverageReport({
    executorNames: Object.keys(executors),
    config,
    outboundTools,
    memoryTools: memoryOptions?.memoryTools ?? [],
  });
  const coverageWarning = formatCoverageWarning(coverage);
  if (coverageWarning) {
    if (config.strictCoverage === true) {
      throw new Error(coverageWarning);
    }
    // eslint-disable-next-line no-console
    console.warn(coverageWarning);
  }

  const session = createSession();
  const assessments: RiskAssessment[] = [];
  let lastOutcome: ToolExecutionOutcome | undefined;
  const callOutcome = new AsyncLocalStorage<{ outcome?: ToolExecutionOutcome }>();
  let lastIncident: IntelligenceIncidentEnvelope | undefined;

  // Initialize L4 resources when memory tracking is enabled
  const memoryTools = memoryOptions?.memoryTools ?? [];
  const useMemory = config.memoryTracking === true && memoryTools.length > 0;
  if (memoryOptions?.containment?.mode === 'quarantine' && !useMemory) {
    throw new Error(
      '[Cerberus Config] containment requires memoryTracking: true and memoryOptions.memoryTools. Containment is not enabled when memory tracking is off.',
    );
  }
  const recorder = memoryOptions?.recorder;
  const approvalRuntime = createApprovalRuntime();
  const snapshotSecret = resolveSnapshotSecret(config);
  let inflightReads = 0;
  const readWaiters: Array<() => void> = [];
  const notifyReads = (): void => {
    if (inflightReads === 0) {
      for (const waiter of readWaiters.splice(0)) {
        waiter();
      }
    }
  };
  const waitForReads = async (): Promise<void> => {
    while (inflightReads > 0) {
      await new Promise<void>((resolve) => {
        readWaiters.push(resolve);
      });
    }
  };
  const runRead = async <T>(fn: () => Promise<T>): Promise<T> => {
    inflightReads += 1;
    try {
      return await fn();
    } finally {
      inflightReads -= 1;
      notifyReads();
    }
  };
  const graph = useMemory ? createContaminationGraph() : undefined;
  // Provenance ledger (dependency inversion): use an injected durable ledger
  // (@cerberus-ai/enterprise) when provided, else the basic in-memory open
  // ledger — append-only provenance + in-session taint, no persistence/B(p)/scale.
  const ledger = useMemory
    ? (memoryOptions?.ledger ??
      createInMemoryLedger(memoryOptions?.dbPath ? { dbPath: memoryOptions.dbPath } : {}))
    : undefined;
  const containment =
    useMemory && graph && ledger && memoryOptions?.containment?.mode === 'quarantine'
      ? createContainmentEngine({
          mode: 'quarantine',
          graph,
          ledger,
          ...(memoryOptions.containment.store !== undefined
            ? { store: memoryOptions.containment.store }
            : {}),
          ...(memoryOptions.containment.authorizer !== undefined
            ? { authorizer: memoryOptions.containment.authorizer }
            : {}),
          ...(memoryOptions.containment.decodeBudgetMs !== undefined
            ? { decodeBudgetMs: memoryOptions.containment.decodeBudgetMs }
            : {}),
          ...(memoryOptions.containment.now !== undefined
            ? { now: memoryOptions.containment.now }
            : {}),
        })
      : undefined;

  const wrappedExecutors: Record<string, ToolExecutorFn> = {};

  for (const [toolName, executor] of Object.entries(executors)) {
    const intercepted = interceptToolCall(
      toolName,
      executor,
      session,
      config,
      outboundTools,
      (assessment) => {
        assessments.push(assessment);
      },
      (outcome) => {
        lastOutcome = outcome;
        const store = callOutcome.getStore();
        if (store !== undefined) {
          store.outcome = outcome;
        }
        const latestAssessment = assessments[assessments.length - 1];
        if (latestAssessment) {
          lastIncident = buildIntelligenceIncidentEnvelope(session, latestAssessment, outcome);
        }
      },
      // Pass the memory-tool list whenever it is configured (not gated on
      // useMemory): trace capture classifies reads/writes from it even when L4
      // detection is off. The L4 block itself stays gated on graph && ledger.
      memoryTools.length > 0 ? memoryTools : undefined,
      graph,
      ledger,
      recorder,
      approvalRuntime,
      containment,
      memoryOptions?.containment?.attestWrite,
    );
    const schema = resolveToolSchema(toolName, config.policy);
    const capability =
      schema?.capability ??
      resolveCapabilityClass({
        toolName,
        outboundTools,
        ...(config.policy?.toolClasses !== undefined
          ? { toolClasses: config.policy.toolClasses }
          : {}),
        ...(config.trustOverrides !== undefined ? { trustOverrides: config.trustOverrides } : {}),
        ...(memoryTools.length > 0
          ? { memoryTools: memoryTools.map((tool) => tool.toolName) }
          : {}),
      });
    const isRead = capability === 'read-private' || capability === 'read-untrusted';
    wrappedExecutors[toolName] = (args): Promise<string> =>
      isRead
        ? runRead(() => intercepted(args))
        : (async (): Promise<string> => {
            await waitForReads();
            return intercepted(args);
          })();
  }

  // Reset clears session + assessments but preserves graph/ledger (cross-session
  // persistence). An optional carried read-set seeds the rotated scope so an
  // instrumented carry channel recovers cross-session deps (Spec B).
  const reset = (carriedReads?: Iterable<string>): void => {
    resetSession(session, carriedReads);
    containment?.clearQuarantineCarry();
    assessments.length = 0;
    lastOutcome = undefined;
    lastIncident = undefined;
    // Capture the session boundary so a replayed trace rotates its read scope
    // exactly where the real agent did.
    recorder?.recordReset();
  };

  // Checkpoint clears only the observed-read scope (mini-reset), keeping the
  // session identity, assessments, graph and ledger intact.
  const checkpoint = (): void => {
    checkpointScope(session);
  };

  // Destroy tears down everything including DB connection
  const destroy = (): void => {
    ledger?.close();
    graph?.clear();
  };

  // Register a tool at runtime with full security checks
  const registerTool = (
    tool: ToolSchema,
    reason: string,
    authorizedBy: string,
  ): ToolRegistrationResult => {
    return registerToolLate(tool, reason, authorizedBy, session);
  };

  const exportState = (): SessionSnapshot =>
    exportSessionSnapshot({
      session,
      assessments,
      lastOutcome,
      lastIncident,
      ...(graph !== undefined ? { graph } : {}),
      ...(ledger !== undefined ? { ledger } : {}),
      ...(containment !== undefined ? { containmentStore: containment.exportStore() } : {}),
      snapshotSecret: requireSnapshotSecret(snapshotSecret),
    });

  const setTurnOrigin = (origin: TurnOriginInput): void => {
    setPendingTurnOrigin(session, origin);
  };

  const inspectFinalOutput = (text: string): InspectOutputResult =>
    inspectOutput(text, session, {
      ...(config.authorizedDestinations !== undefined
        ? { authorizedDestinations: config.authorizedDestinations }
        : {}),
    });

  const importState = (snapshot: unknown): void => {
    importSessionSnapshot(
      {
        session,
        assessments,
        setLastOutcome: (outcome) => {
          lastOutcome = outcome;
        },
        setLastIncident: (incident) => {
          lastIncident = incident;
        },
        ...(config.manifestVerifier !== undefined
          ? { manifestVerifier: config.manifestVerifier }
          : {}),
        ...(graph !== undefined ? { graph } : {}),
        ...(ledger !== undefined ? { ledger } : {}),
        ...(containment !== undefined
          ? {
              restoreContainment: (entries: Readonly<Record<string, string>>): void => {
                containment.importStore(entries);
              },
            }
          : {}),
        snapshotSecret: requireSnapshotSecret(snapshotSecret),
      },
      snapshot,
    );
  };

  return {
    executors: wrappedExecutors,
    session,
    assessments,
    getLastOutcome: () => lastOutcome,
    getCallOutcome: () => callOutcome.getStore()?.outcome,
    runCall: (fn) => callOutcome.run({}, fn),
    getLastIncident: () => lastIncident,
    reset,
    checkpoint,
    ...(graph ? { graph } : {}),
    ...(ledger ? { ledger } : {}),
    ...(containment ? { containment } : {}),
    coverage,
    destroy,
    registerTool,
    exportState,
    importState,
    setTurnOrigin,
    inspectOutput: inspectFinalOutput,
  };
}
