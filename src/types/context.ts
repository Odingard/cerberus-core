/**
 * Runtime context passed to detection layers for each tool call.
 * This is the generic interface — not tied to any specific agent framework.
 */

import type { TurnId, SessionId } from './signals.js';

/** What caused this turn to run. Evidence only in v1; omitted means `unknown`. */
export type TurnTrigger = 'user' | 'tool-result' | 'agent-handoff' | 'memory' | 'unknown';

/**
 * Origin record for one turn. Callers supply everything except `turnId`,
 * which the interceptor fills when the turn starts.
 */
export interface TurnOrigin {
  readonly turnId: TurnId;
  readonly agentId?: string;
  readonly parentAgentId?: string;
  readonly trigger: TurnTrigger;
  readonly triggerTurnId?: TurnId;
  readonly contentSources: readonly string[];
}

/** Caller-supplied origin for the next turn. `turnId` is assigned by the engine. */
export type TurnOriginInput = Omit<TurnOrigin, 'turnId'>;

/** Describes a single tool invocation for detection analysis. */
export interface ToolCallContext {
  readonly turnId: TurnId;
  readonly sessionId: SessionId;
  readonly toolName: string;
  readonly toolArguments: Record<string, unknown>;
  readonly toolResult: string;
  readonly timestamp: number;
  readonly origin?: TurnOrigin;
}
