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

/** Collect every string found in a bounded walk, plus the JSON serialization. */
export function collectArgumentStrings(args: Record<string, unknown>): string[] {
  const strings: string[] = [];
  for (const entry of walkArguments(args)) {
    if (typeof entry.value === 'string' && entry.value.length > 0) {
      strings.push(entry.value);
    }
  }
  try {
    strings.push(JSON.stringify(args));
  } catch {
    // Ignore non-serializable arguments; walked strings still apply.
  }
  return strings;
}
