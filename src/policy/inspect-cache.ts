/**
 * Per-argument inspection cache.
 *
 * Policy checks walk, stringify, and decode the same argument object several
 * times per call. The cache is keyed by object identity and is valid for the
 * duration of one decision.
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

const cache = new WeakMap<Record<string, unknown>, CachedArgumentInspection>();

function serializePolicyArguments(args: Record<string, unknown>): string {
  try {
    return JSON.stringify(args);
  } catch {
    return Object.values(args)
      .map((value) => String(value))
      .join(' ');
  }
}

/** Inspect, serialize, and decode tool arguments once per object identity. */
export function cachedArgumentInspection(args: Record<string, unknown>): CachedArgumentInspection {
  const hit = cache.get(args);
  if (hit !== undefined) {
    return hit;
  }
  const inspection = inspectArguments(args);
  const serialized = serializePolicyArguments(args);
  const expanded = expandArgumentsForInspection(inspection.strings);
  const hay = `${serialized}\n${expanded.text}`;
  const lowerHay = asciiLower(hay);
  const cached: CachedArgumentInspection = {
    inspection,
    serialized,
    expandedText: expanded.text,
    expandedOpaque: expanded.opaque,
    expandedTruncated: expanded.truncated,
    hay,
    lowerHay,
    hayDigits: digitsOnly(lowerHay),
  };
  cache.set(args, cached);
  return cached;
}
