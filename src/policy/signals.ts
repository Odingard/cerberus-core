/**
 * Convert PDP signal names into detection-session signals.
 */

import type { DetectionSignal, TurnId } from '../types/signals.js';
import type { PolicySignalName } from './types.js';

/** Build a POLICY-layer detection signal. */
export function policyDetectionSignal(
  name: PolicySignalName,
  turnId: TurnId,
  toolName: string,
  detail: string,
): DetectionSignal {
  return {
    layer: 'POLICY',
    signal: name,
    turnId,
    toolName,
    detail,
    timestamp: Date.now(),
  };
}
