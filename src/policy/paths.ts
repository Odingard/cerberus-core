/**
 * Path containment for resource checks.
 *
 * Paths are decoded, canonicalized, and checked against allowed roots
 * with a directory boundary. A prefix such as `/data/reports.bak` does
 * not match `/data/reports`. Encoded traversal is decoded before the
 * check. Existing paths are resolved through symlinks when possible.
 */

import { realpathSync } from 'node:fs';
import { posix, resolve, sep } from 'node:path';

function decodePath(resource: string): string {
  let current = resource.trim();
  for (let i = 0; i < 3; i += 1) {
    try {
      const next = decodeURIComponent(current);
      if (next === current) {
        break;
      }
      current = next;
    } catch {
      break;
    }
  }
  return current;
}

/** Canonicalize a resource path. Returns undefined when the path is unusable. */
export function canonicalizeResourcePath(resource: string): string | undefined {
  const decoded = decodePath(resource);
  if (decoded.length === 0 || decoded.includes('\0')) {
    return undefined;
  }
  const unified = decoded.replace(/\\/g, '/');
  const normalized = posix.normalize(unified);
  try {
    return realpathSync(normalized);
  } catch {
    return resolve(normalized);
  }
}

function withBoundary(root: string): string {
  return root.endsWith(sep) ? root : `${root}${sep}`;
}

/** True when the canonical path is the root or a descendant of it. */
export function pathIsInsideAllowlist(resource: string, allowed: readonly string[]): boolean {
  const candidate = canonicalizeResourcePath(resource);
  if (candidate === undefined) {
    return false;
  }
  return allowed.some((root) => {
    const allowedRoot = canonicalizeResourcePath(root);
    if (allowedRoot === undefined) {
      return false;
    }
    return candidate === allowedRoot || candidate.startsWith(withBoundary(allowedRoot));
  });
}

/** True when a path contains traversal after decoding. */
export function pathHasTraversal(resource: string): boolean {
  const decoded = decodePath(resource).replace(/\\/g, '/');
  return decoded.split('/').includes('..') || decoded.includes('\0');
}
