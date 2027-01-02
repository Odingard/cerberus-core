import type { ContainmentStore } from './types.js';

/** Process-local default store. */
export function createMemoryContainmentStore(): ContainmentStore {
  const data = new Map<string, string>();
  return {
    get: (key: string): string | undefined => data.get(key),
    put: (key: string, value: string): void => {
      data.set(key, value);
    },
    delete: (key: string): void => {
      data.delete(key);
    },
    keys: (): readonly string[] => [...data.keys()].sort(),
  };
}
