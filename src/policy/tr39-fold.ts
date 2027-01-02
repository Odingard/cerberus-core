/**
 * Shared TR39 folding for dot, slash, and backslash confusables.
 * Used by starter destination scanning and tool-name normalization.
 */

import { TR39_DOT_SLASH_CONFUSABLES } from './tr39-confusables.js';

/** Replace every character whose TR39 skeleton is ".", "/", or "\\" . */
export function foldDotSlashConfusables(text: string): string {
  let out = '';
  for (const char of text) {
    out += TR39_DOT_SLASH_CONFUSABLES.get(char) ?? char;
  }
  return out;
}

/** True when the first non-space character is a path or destination marker. */
export function startsWithPathMarker(text: string): boolean {
  const folded = foldDotSlashConfusables(text).trimStart();
  const first = folded[0] ?? '';
  return (
    first === '/' ||
    first === '\\' ||
    first === '?' ||
    first === '#' ||
    first === ':' ||
    first === '@'
  );
}
