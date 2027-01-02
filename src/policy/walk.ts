/**
 * Bounded traversal of tool arguments. Nested objects and arrays are
 * inspected up to a fixed depth and key budget so a hostile payload cannot
 * hide privilege fields below the top level.
 */

export const MAX_ARG_DEPTH = 8;
export const MAX_ARG_KEYS = 200;

export interface WalkEntry {
  readonly path: string;
  readonly key: string;
  readonly value: unknown;
}

export interface ArgumentInspection {
  readonly strings: readonly string[];
  readonly truncated: boolean;
}

/** Walk argument structures and yield every key/value within the bounds. */
export function walkArguments(
  args: Record<string, unknown>,
  maxDepth = MAX_ARG_DEPTH,
  maxKeys = MAX_ARG_KEYS,
): WalkEntry[] {
  const out: WalkEntry[] = [];
  const visit = (value: unknown, path: string, depth: number): void => {
    if (out.length >= maxKeys || depth > maxDepth) {
      return;
    }
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length && out.length < maxKeys; i += 1) {
        visit(value[i], `${path}[${String(i)}]`, depth + 1);
      }
      return;
    }
    if (value !== null && typeof value === 'object') {
      for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
        if (out.length >= maxKeys) {
          return;
        }
        out.push({ path: path === '' ? key : `${path}.${key}`, key, value: entry });
        visit(entry, path === '' ? key : `${path}.${key}`, depth + 1);
      }
    }
  };
  visit(args, '', 0);
  return out;
}

function collectNested(
  value: unknown,
  strings: string[],
  depth: number,
  budget: { keys: number; truncated: boolean },
): void {
  if (budget.truncated) {
    return;
  }
  if (depth > MAX_ARG_DEPTH || budget.keys >= MAX_ARG_KEYS) {
    budget.truncated = true;
    return;
  }
  if (typeof value === 'string') {
    if (value.length > 0) {
      strings.push(value);
    }
    return;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    strings.push(String(value));
    return;
  }
  if (Array.isArray(value)) {
    const adjacent: string[] = [];
    for (const entry of value) {
      collectNested(entry, strings, depth + 1, budget);
      if (typeof entry === 'string' && entry.length > 0) {
        adjacent.push(entry);
      }
    }
    if (adjacent.length >= 2) {
      strings.push(adjacent.join(''));
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (budget.keys >= MAX_ARG_KEYS) {
        budget.truncated = true;
        return;
      }
      budget.keys += 1;
      if (key.length > 0) {
        strings.push(key);
      }
      collectNested(entry, strings, depth + 1, budget);
    }
  }
}

const INSPECTION_CACHE = new WeakMap<Record<string, unknown>, ArgumentInspection>();

/** Collect every nested string, number, and object key within the inspection bounds. */
export function inspectArguments(args: Record<string, unknown>): ArgumentInspection {
  const cached = INSPECTION_CACHE.get(args);
  if (cached !== undefined) {
    return cached;
  }
  const strings: string[] = [];
  const budget = { keys: 0, truncated: false };
  collectNested(args, strings, 0, budget);
  try {
    strings.push(JSON.stringify(args));
  } catch {
    // Ignore non-serializable arguments; walked strings still apply.
  }
  const inspection = { strings, truncated: budget.truncated };
  INSPECTION_CACHE.set(args, inspection);
  return inspection;
}

/** Collect every string found in a bounded walk, plus the JSON serialization. */
export function collectArgumentStrings(args: Record<string, unknown>): string[] {
  return [...inspectArguments(args).strings];
}
