/**
 * Canonical form for tool, connector, and catalog names.
 *
 * Pin, connector, and catalog matching uses this form so a case,
 * separator, or compatibility variant cannot look unconfigured and
 * fall through to a live adapter schema.
 */

const SEPARATORS = /[._\-/]+/g;
const EDGE_DOTS = /^\.+|\.+$/g;
function isAscii(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) > 127) {
      return false;
    }
  }
  return true;
}
const NORMALIZE_CACHE_LIMIT = 4096;
const normalizeCache = new Map<string, string>();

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
  '\u2044': '/',
  '\u2215': '/',
  '\u00B7': '.',
  '\u2024': '.',
};

function foldConfusables(value: string): string {
  let changed = false;
  const chars: string[] = [];
  for (const char of value) {
    const folded = CONFUSABLES[char];
    if (folded !== undefined) {
      changed = true;
      chars.push(folded);
    } else {
      chars.push(char);
    }
  }
  return changed ? chars.join('') : value;
}

function canonicalize(name: string): string {
  const trimmed = name.trim();
  if (isAscii(trimmed)) {
    return trimmed.toLowerCase().replace(SEPARATORS, '.').replace(EDGE_DOTS, '');
  }
  return foldConfusables(trimmed.normalize('NFKC'))
    .toLowerCase()
    .replace(SEPARATORS, '.')
    .replace(EDGE_DOTS, '');
}

/** Trim, NFKC, fold cheap confusables, case-fold, and unify separators. */
export function normalizeToolName(name: string): string {
  const cached = normalizeCache.get(name);
  if (cached !== undefined) {
    return cached;
  }
  const normalized = canonicalize(name);
  if (normalizeCache.size >= NORMALIZE_CACHE_LIMIT) {
    normalizeCache.clear();
  }
  normalizeCache.set(name, normalized);
  return normalized;
}

/** True when two tool or connector names are the same after normalization. */
export function toolNamesMatch(left: string, right: string): boolean {
  return left === right || normalizeToolName(left) === normalizeToolName(right);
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
