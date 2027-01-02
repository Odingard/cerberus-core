import type { ContainmentErrorCode, QuarantineReceipt } from './types.js';

/** Typed containment failure. Carries the receipt a caller can log. */
export class ContainmentError extends Error {
  readonly code: ContainmentErrorCode;
  readonly receipt: QuarantineReceipt;

  constructor(code: ContainmentErrorCode, receipt: QuarantineReceipt, message?: string) {
    super(
      message ??
        `[Cerberus] ${code} ${receipt.recordId} designation=${receipt.designationId} ${receipt.reason}`,
    );
    this.name = 'ContainmentError';
    this.code = code;
    this.receipt = receipt;
  }
}

export function formatQuarantineWithhold(receipt: QuarantineReceipt): string {
  return `[Cerberus] Memory quarantined — ${JSON.stringify(receipt)}`;
}

export function formatStaleAncestry(receipt: QuarantineReceipt): string {
  return `[Cerberus] STALE_ANCESTRY — ${JSON.stringify(receipt)}`;
}

export function formatUnattributedWrite(receipt: QuarantineReceipt): string {
  return `[Cerberus] UNATTRIBUTED_WRITE — ${JSON.stringify(receipt)}`;
}
