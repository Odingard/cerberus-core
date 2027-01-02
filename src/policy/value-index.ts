/**
 * Canonical forms of session private/privileged values.
 *
 * Matching still uses the same substring and digit rules as the unindexed
 * loops. Forms are rebuilt from the current set contents on every call.
 */

import { asciiLower, digitsOnly } from './ascii.js';

export interface IndexedValue {
  readonly raw: string;
  readonly lower: string;
  readonly digits: string;
  readonly reversedDigits: string;
}

function reverseDigits(digits: string): string {
  let out = '';
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    out += digits[i];
  }
  return out;
}

/** Return canonical forms for every value currently in the set. */
export function indexedValues(values: ReadonlySet<string>): readonly IndexedValue[] {
  const next: IndexedValue[] = [];
  for (const raw of values) {
    const lower = asciiLower(raw);
    const digits = digitsOnly(lower);
    next.push({
      raw,
      lower,
      digits,
      reversedDigits: reverseDigits(digits),
    });
  }
  return next;
}

/** True when haystack contains the value under the URL/argument private-data rules. */
export function haystackContainsIndexedValue(
  lowerHay: string,
  hayDigits: string,
  value: IndexedValue,
  matchReversedDigits: boolean,
): boolean {
  if (value.lower.length >= 4 && lowerHay.includes(value.lower)) {
    return true;
  }
  if (value.digits.length < 9) {
    return false;
  }
  if (hayDigits.includes(value.digits)) {
    return true;
  }
  return matchReversedDigits && hayDigits.includes(value.reversedDigits);
}
