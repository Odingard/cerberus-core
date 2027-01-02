import type { DetectorFailSafeReason } from './types.js';

/** Detector failure that fusion maps onto a fail-safe regex result. */
export class DetectorError extends Error {
  readonly reason: DetectorFailSafeReason;

  constructor(reason: DetectorFailSafeReason, message: string) {
    super(message);
    this.name = 'DetectorError';
    this.reason = reason;
  }
}

export function isMissingDependency(error: unknown): boolean {
  if (!(error instanceof Error)) {
    return false;
  }
  const code = 'code' in error ? String(error.code) : '';
  return (
    code === 'ERR_MODULE_NOT_FOUND' ||
    code === 'MODULE_NOT_FOUND' ||
    /cannot find (?:package|module)/i.test(error.message) ||
    /could not resolve/i.test(error.message) ||
    /failed to resolve/i.test(error.message)
  );
}
