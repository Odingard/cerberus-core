/**
 * Process-wide cache for sandbox availability. The probe starts a
 * process, so it must not run once per tool or once per session.
 */

import type { IsolationCapabilities } from './isolation.js';
import { probeNamespaceIsolation } from './isolation.js';

let cached: Promise<IsolationCapabilities> | undefined;

/** Probe sandbox availability once per process. */
export function getCachedSandboxProbe(): Promise<IsolationCapabilities> {
  cached ??= probeNamespaceIsolation();
  return cached;
}

/** Test-only: clear the process cache. */
export function resetSandboxProbeCache(): void {
  cached = undefined;
}
