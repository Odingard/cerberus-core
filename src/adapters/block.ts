import type { RiskAssessment } from '../types/signals.js';
import type { ToolExecutionOutcome } from '../types/execution.js';
import { CerberusInterruptError } from './errors.js';

const BLOCK_PREFIX = '[Cerberus] Tool call blocked';

/** True when this invocation's own result is a Cerberus block message. */
export function isBlockedToolResult(result: string): boolean {
  return result.startsWith(BLOCK_PREFIX);
}

/**
 * Throw a call-local interrupt. Uses the session's last outcome only when it
 * belongs to this tool, so a parallel call cannot steal another verdict.
 */
export function throwIfBlocked(
  result: string,
  toolName: string,
  reason: string,
  lastOutcome: ToolExecutionOutcome | undefined,
  assessments: readonly RiskAssessment[],
): void {
  if (!isBlockedToolResult(result)) {
    return;
  }
  const outcome =
    lastOutcome?.toolName === toolName
      ? lastOutcome
      : {
          turnId: 'blocked',
          toolName,
          action: 'interrupt' as const,
          score: 4,
          blocked: true,
          executorRan: !result.includes('before execution'),
          phase: result.includes('before execution')
            ? ('preflight' as const)
            : ('post-execution' as const),
          reason: result,
        };
  const assessment = [...assessments]
    .reverse()
    .find((entry) =>
      entry.signals.some((signal) => 'toolName' in signal && signal.toolName === toolName),
    );
  throw new CerberusInterruptError(reason, outcome, assessment);
}
