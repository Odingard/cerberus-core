/**
 * Rogue-agent hook: after repeated blocked or anomalous turns, call the
 * owner's `revoke` once. Cerberus detects; revoking the agent's access is
 * done by whatever `revoke` calls.
 */

import type { CerberusConfig } from '../types/config.js';

type Assessment = Parameters<NonNullable<CerberusConfig['onAssessment']>>[0];

export interface RogueAgentEvent {
  readonly toolName: string;
  readonly turnId: string;
  readonly strikes: number;
  readonly signals: readonly string[];
}

export interface RogueAgentOptions {
  /** Strikes before revoking (default 3). */
  readonly maxStrikes?: number;
  readonly revoke: (event: RogueAgentEvent) => void | Promise<void>;
  /** Told when `revoke` fails; the hook stays tripped. */
  readonly onError?: (error: unknown) => void;
}

export interface RogueAgentHook {
  /** Pass as `config.onAssessment`. */
  readonly onAssessment: (assessment: Assessment) => void;
  readonly tripped: () => boolean;
  readonly reset: () => void;
}

export function createRogueAgentHook(options: RogueAgentOptions): RogueAgentHook {
  const limit = options.maxStrikes ?? 3;
  if (!Number.isInteger(limit) || limit < 1) {
    throw new Error('maxStrikes must be a whole number of at least 1');
  }
  let strikes = 0;
  let done = false;
  const fail = (error: unknown): void => options.onError?.(error);
  return {
    onAssessment: (assessment): void => {
      // Strike only when the call was withheld or denied. A successful send
      // can still be scored interrupt after repeated outbound drift.
      const strike =
        assessment.blocked === true || assessment.held === true || assessment.executorRan === false;
      if (!strike) return;
      strikes += 1;
      if (done || strikes < limit) return;
      done = true;
      try {
        void Promise.resolve(
          options.revoke({
            toolName: assessment.toolName,
            turnId: assessment.turnId,
            strikes,
            signals: assessment.signals,
          }),
        ).catch(fail);
      } catch (error) {
        fail(error);
      }
    },
    tripped: () => done,
    reset: (): void => {
      strikes = 0;
      done = false;
    },
  };
}
