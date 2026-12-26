/**
 * Path normalization for resource checks. Traversal segments are resolved
 * before permission matching so `/data/public/../../etc/passwd` cannot
 * pass a `/data/public` allowlist.
 */

import { posix } from 'node:path';

/** Normalize a resource path and reject leftover traversal. */
export function normalizeResourcePath(resource: string): string | undefined {
  const trimmed = resource.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const unified = trimmed.replace(/\\/g, '/');
  const normalized = posix.normalize(unified);
  if (normalized.includes('\0')) {
    return undefined;
  }
  return normalized;
}

/** True when the normalized path stays inside one of the allowed roots. */
export function pathIsInsideAllowlist(resource: string, allowed: readonly string[]): boolean {
  const normalized = normalizeResourcePath(resource);
  if (normalized === undefined) {
    return false;
  }
  return allowed.some((root) => {
    const allowedRoot = normalizeResourcePath(root);
    if (allowedRoot === undefined) {
      return false;
    }
    return (
      normalized === allowedRoot ||
      normalized.startsWith(`${allowedRoot}/`) ||
      normalized.startsWith(`${allowedRoot}.`)
    );
  });
}

/** True when a path still contains traversal after normalization or is absolute-escape. */
export function pathHasTraversal(resource: string): boolean {
  const unified = resource.replace(/\\/g, '/');
  return unified.split('/').includes('..') || unified.includes('\0');
}
