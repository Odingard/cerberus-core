/**
 * Per-call argument inspection helpers.
 *
 * Policy checks walk, stringify, and decode the same argument object several
 * times per call. Results are always recomputed from the current contents so a
 * mutated args object cannot reuse a prior inspection.
 */

import { expandArgumentsForInspection } from './decode.js';
import { inspectArguments, type ArgumentInspection } from './walk.js';
import { asciiLower, digitsOnly } from './ascii.js';

export interface CachedArgumentInspection {
  readonly inspection: ArgumentInspection;
  readonly serialized: string;
  readonly expandedText: string;
  readonly expandedOpaque: boolean;
  readonly expandedTruncated: boolean;
  readonly hay: string;
  readonly lowerHay: string;
  readonly hayDigits: string;
}

function serializePolicyArguments(args: Record<string, unknown>): string {
  try {
    return JSON.stringify(args);
  } catch {
    return Object.values(args)
      .map((value) => String(value))
      .join(' ');
  }
}

/** Inspect, serialize, and decode tool arguments from their current contents. */
export function cachedArgumentInspection(args: Record<string, unknown>): CachedArgumentInspection {
  const inspection = inspectArguments(args);
  const serialized = serializePolicyArguments(args);
  const expanded = expandArgumentsForInspection(inspection.strings);
  const hay = `${serialized}\n${expanded.text}`;
  const lowerHay = asciiLower(hay);
  return {
    inspection,
    serialized,
    expandedText: expanded.text,
    expandedOpaque: expanded.opaque,
    expandedTruncated: expanded.truncated,
    hay,
    lowerHay,
    hayDigits: digitsOnly(lowerHay),
  };
}
