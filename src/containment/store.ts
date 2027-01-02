/**
 * In-memory default {@link ContainmentStore}. Callers inject a durable store
 * when they need nonces and the quarantine log to survive restart.
 */

import type { ContainmentSnapshot, ContainmentStore } from './types.js';

/** Create an in-memory containment store. */
export function createMemoryContainmentStore(initial?: ContainmentSnapshot): ContainmentStore {
  let snapshot: ContainmentSnapshot | undefined = initial;
  return {
    load: (): ContainmentSnapshot | undefined => snapshot,
    save: (next: ContainmentSnapshot): void => {
      snapshot = next;
    },
  };
}
