import type { RiskAssessment } from '../types/signals.js';
import type { ToolExecutionOutcome } from '../types/execution.js';

/** Raised by strict framework adapters when Cerberus interrupts execution. */
export class CerberusInterruptError extends Error {
  readonly reason: string;
  readonly outcome: ToolExecutionOutcome;
  readonly assessment?: RiskAssessment;

  constructor(reason: string, outcome: ToolExecutionOutcome, assessment?: RiskAssessment) {
    super(`Cerberus interrupted execution: ${reason}`);
    this.name = 'CerberusInterruptError';
    this.reason = reason;
    this.outcome = outcome;
    if (assessment) {
      this.assessment = assessment;
    }
  }
}
