import type { RiskAction } from './signals.js';

/** Where Cerberus made the execution decision for a tool call. */
export type ToolExecutionPhase = 'preflight' | 'post-execution' | 'context-window';

/** Structured outcome for the most recent guarded tool invocation. */
export interface ToolExecutionOutcome {
  /** Unique turn identifier for this invocation. */
  readonly turnId: string;
  /** Tool that was invoked. */
  readonly toolName: string;
  /** Final Cerberus action for the turn. */
  readonly action: RiskAction;
  /** Correlated risk score for the turn. */
  readonly score: number;
  /** Whether Cerberus blocked the tool result. */
  readonly blocked: boolean;
  /** Whether the underlying executor actually ran. */
  readonly executorRan: boolean;
  /** Stage where Cerberus made the decision. */
  readonly phase: ToolExecutionPhase;
  /** PDP effect when the pre-execution policy ran. */
  readonly policyEffect?: 'allow' | 'deny' | 'hold' | 'redact';
  /** Whether the call was held for human approval. */
  readonly held?: boolean;
  /** Human-readable policy reason when the call was denied or held. */
  readonly reason?: string;
  /** Masked entity type and path. Present when {@link policyEffect} is `redact`. */
  readonly redactions?: readonly import('../policy/types.js').RedactionRecord[];
  /**
   * Detector fusion metadata for this turn. Present only when
   * `config.detectors` is non-empty.
   */
  readonly injectionDetection?: {
    readonly flagged: boolean;
    readonly confidence: number;
    readonly regexFlagged: boolean;
    readonly detectors: readonly {
      readonly name: string;
      readonly score: number;
      readonly label: string;
      readonly flagged: boolean;
      readonly failSafe: boolean;
      readonly reason?: string;
      readonly latencyMs: number;
    }[];
  };
}

/** Format a stable blocked-tool message for string-based integrations. */
export function formatBlockedToolMessage(outcome: ToolExecutionOutcome): string {
  const timing = outcome.executorRan ? 'after execution' : 'before execution';
  if (outcome.reason !== undefined && outcome.reason.length > 0) {
    return `[Cerberus] Tool call blocked ${timing} — ${outcome.reason}`;
  }
  return `[Cerberus] Tool call blocked ${timing} — risk score ${String(outcome.score)}/4`;
}
