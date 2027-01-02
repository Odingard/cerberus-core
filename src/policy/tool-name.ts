/**
 * Canonical form for tool, connector, and catalog names.
 *
 * Pin, connector, and catalog matching uses this form so a case,
 * separator, or compatibility variant cannot look unconfigured and
 * fall through to a live adapter schema.
 */

import { foldDotSlashConfusables } from './tr39-fold.js';

const SEPARATORS = /[._\-/]+/g;

/** Common Latin lookalikes. NFKC does not fold these. */
const CONFUSABLES: Readonly<Record<string, string>> = {
  '\u0430': 'a',
  '\u0435': 'e',
  '\u043E': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0443': 'y',
  '\u0445': 'x',
  '\u0456': 'i',
  '\u04BB': 'h',
  '\u03B1': 'a',
  '\u03BF': 'o',
  '\u03C1': 'p',
  '\u2010': '-',
  '\u2011': '-',
  '\u2012': '-',
  '\u2013': '-',
  '\u2014': '-',
  '\u2212': '-',
};

function foldConfusables(value: string): string {
  let out = '';
  for (const char of value) {
    out += CONFUSABLES[char] ?? char;
  }
  return out;
}

/** Trim, NFKC, fold cheap confusables, case-fold, and unify separators. */
export function normalizeToolName(name: string): string {
  return foldDotSlashConfusables(foldConfusables(name.normalize('NFKC').trim()))
    .toLowerCase()
    .replace(SEPARATORS, '.')
    .replace(/^\.+|\.+$/g, '');
}

/** True when two tool or connector names are the same after normalization. */
export function toolNamesMatch(left: string, right: string): boolean {
  return normalizeToolName(left) === normalizeToolName(right);
}

/** True when `toolName` is the connector id or a namespaced operation of it. */
export function connectorOwnsTool(connectorId: string, toolName: string): boolean {
  const connector = normalizeToolName(connectorId);
  const tool = normalizeToolName(toolName);
  return connector.length > 0 && (tool === connector || tool.startsWith(`${connector}.`));
}

export type NormalizedLookup<T> = T | undefined | 'ambiguous';

/** Exact name first, then a unique normalized match. */
export function uniqueNormalizedMatch<T>(
  items: readonly T[],
  nameOf: (item: T) => string,
  toolName: string,
): NormalizedLookup<T> {
  const exact = items.find((item) => nameOf(item) === toolName);
  if (exact !== undefined) {
    return exact;
  }
  const needle = normalizeToolName(toolName);
  const matches = items.filter((item) => normalizeToolName(nameOf(item)) === needle);
  if (matches.length > 1) {
    return 'ambiguous';
  }
  return matches[0];
}

/** Exact record key first, then a unique normalized key. */
export function lookupNormalizedKey<T>(
  record: Readonly<Record<string, T>> | undefined,
  toolName: string,
): NormalizedLookup<T> {
  if (record === undefined) {
    return undefined;
  }
  if (Object.prototype.hasOwnProperty.call(record, toolName)) {
    return record[toolName];
  }
  const needle = normalizeToolName(toolName);
  const keys = Object.keys(record).filter((key) => normalizeToolName(key) === needle);
  if (keys.length > 1) {
    return 'ambiguous';
  }
  const key = keys[0];
  return key === undefined ? undefined : record[key];
}
