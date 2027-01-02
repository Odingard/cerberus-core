import type { RiskAssessment } from '../types/signals.js';
import type { ToolExecutionOutcome } from '../types/execution.js';
import { CerberusInterruptError } from './errors.js';

/**
 * Interrupt only when this call's structured outcome says it was blocked
 * for its own decision. A later or parallel non-outbound call that the
 * engine withheld because the session score is already high is not this
 * call's interrupt.
 */
export function shouldInterruptOutcome(
  outcome: ToolExecutionOutcome | undefined,
  outbound: boolean,
): boolean {
  if (outcome?.blocked !== true) {
    return false;
  }
  if (!outbound && outcome.executorRan && outcome.policyEffect === 'allow') {
    return false;
  }
  return true;
}

/** Throw using this call's structured outcome. */
export function throwIfCallBlocked(
  outcome: ToolExecutionOutcome | undefined,
  outbound: boolean,
  toolName: string,
  reason: string,
  assessments: readonly RiskAssessment[],
): void {
  if (!shouldInterruptOutcome(outcome, outbound) || outcome === undefined) {
    return;
  }
  const assessment = [...assessments]
    .reverse()
    .find((entry) =>
      entry.signals.some((signal) => 'toolName' in signal && signal.toolName === toolName),
    );
  throw new CerberusInterruptError(reason, outcome, assessment);
}
