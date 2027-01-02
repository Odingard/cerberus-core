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
