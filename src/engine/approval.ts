/**
 * Argument-bound approval hold for guarded outbound calls.
 *
 * When configured, an outbound call that would be interrupted — or every
 * outbound call in `always-outbound` mode — waits for an approval decision
 * bound to the exact session, agent, tool, arguments, and turn. Approve
 * releases that call once. Deny, timeout, callback error, hash mismatch, or
 * nonce reuse blocks.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';

import type { ApprovalConfig, ApprovalDecision, ApprovalRequest } from '../types/config.js';

/** In-memory record of approval nonces already consumed by this guard. */
export interface ApprovalRuntime {
  readonly usedNonces: Set<string>;
}

/** Result of an approval hold, including the frozen arguments that were bound. */
export interface ApprovalHoldResult {
  readonly approved: boolean;
  readonly bindingHash: string;
  readonly approvedArguments: Record<string, unknown>;
  readonly expiresAt: number;
}

/** Create a fresh approval runtime for one guard() invocation. */
export function createApprovalRuntime(): ApprovalRuntime {
  return { usedNonces: new Set() };
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => canonicalize(entry));
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined) {
        out[key] = canonicalize(entry);
      }
    }
    return out;
  }
  return value;
}

/** Canonical JSON with sorted object keys so argument order cannot change the hash. */
export function canonicalApprovalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}

/** SHA-256 hex of the canonical approval binding payload. */
export function computeApprovalBindingHash(input: {
  readonly sessionId: string;
  readonly agentId?: string;
  readonly toolName: string;
  readonly arguments: Record<string, unknown>;
  readonly turnId: string;
  readonly expiresAt?: number;
}): string {
  return createHash('sha256')
    .update(
      canonicalApprovalJson({
        sessionId: input.sessionId,
        agentId: input.agentId ?? null,
        toolName: input.toolName,
        arguments: input.arguments,
        turnId: input.turnId,
        expiresAt: input.expiresAt ?? null,
      }),
      'utf8',
    )
    .digest('hex');
}

/** Deep-clone tool arguments so the callback cannot mutate the executed call. */
export function cloneApprovalArguments(args: Record<string, unknown>): Record<string, unknown> {
  return structuredClone(args);
}

function freezeDeep<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    Object.freeze(value);
    for (const entry of Object.values(value)) {
      freezeDeep(entry);
    }
  }
  return value;
}

function randomNonce(): string {
  return randomBytes(16).toString('hex');
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error('approval timeout'));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function isApprovalDecision(value: unknown): value is ApprovalDecision {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const decision = value as Record<string, unknown>;
  if (
    (decision['decision'] !== 'approve' && decision['decision'] !== 'deny') ||
    typeof decision['nonce'] !== 'string' ||
    typeof decision['bindingHash'] !== 'string'
  ) {
    return false;
  }
  if (decision['decision'] === 'deny') {
    return true;
  }
  return (
    typeof decision['approverId'] === 'string' &&
    decision['approverKind'] === 'human' &&
    typeof decision['signature'] === 'string'
  );
}

/** Canonical payload an approval signature must cover. */
export function approvalSignaturePayload(
  decision: Pick<
    ApprovalDecision,
    'decision' | 'bindingHash' | 'nonce' | 'approverId' | 'approverKind'
  >,
  expiresAt: number,
): string {
  return [
    decision.decision,
    decision.bindingHash,
    decision.nonce,
    String(expiresAt),
    decision.approverId ?? '',
    decision.approverKind ?? '',
  ].join('|');
}

/** Sign an approval decision with the approver private key. */
export function signApprovalDecision(
  decision: Pick<
    ApprovalDecision,
    'decision' | 'bindingHash' | 'nonce' | 'approverId' | 'approverKind'
  >,
  expiresAt: number,
  privateKeyPem: string,
): string {
  return sign(
    null,
    Buffer.from(approvalSignaturePayload(decision, expiresAt)),
    createPrivateKey(privateKeyPem),
  ).toString('base64');
}

function signatureValid(
  decision: ApprovalDecision,
  expiresAt: number,
  verificationKey: string,
): boolean {
  if (decision.signature === undefined) {
    return false;
  }
  try {
    return verify(
      null,
      Buffer.from(approvalSignaturePayload(decision, expiresAt)),
      createPublicKey(verificationKey),
      Buffer.from(decision.signature, 'base64'),
    );
  } catch {
    return false;
  }
}

function approverAllowed(
  config: ApprovalConfig,
  decision: ApprovalDecision,
  request: ApprovalRequest,
  expiresAt: number,
): boolean {
  if (decision.approverId === undefined || decision.approverId.length === 0) {
    return false;
  }
  if (request.agentId !== undefined && decision.approverId === request.agentId) {
    return false;
  }
  if (config.verificationKey === undefined || config.verificationKey.length === 0) {
    return false;
  }
  if (
    config.authorizedApprovers === undefined ||
    !config.authorizedApprovers.includes(decision.approverId)
  ) {
    return false;
  }
  if (!signatureValid(decision, expiresAt, config.verificationKey)) {
    return false;
  }
  if (config.verifyApprover !== undefined && config.verifyApprover(decision, request) !== true) {
    return false;
  }
  return true;
}

/**
 * Ask the configured callback for a decision and fail closed unless the
 * decision approves this exact binding hash and an unused nonce.
 *
 * The callback receives a clone of the arguments. The returned
 * `approvedArguments` are a separate frozen clone used for execution.
 */
export async function requestApprovalHold(
  config: ApprovalConfig,
  runtime: ApprovalRuntime,
  request: Omit<ApprovalRequest, 'bindingHash' | 'nonce'>,
): Promise<ApprovalHoldResult> {
  const approvedArguments = freezeDeep(cloneApprovalArguments(request.arguments));
  const nonce = randomNonce();
  const expiresAt = request.expiresAt ?? Date.now() + config.timeoutMs;
  const bindingHash = computeApprovalBindingHash({
    ...request,
    arguments: approvedArguments,
    expiresAt,
  });
  const payload: ApprovalRequest = {
    ...request,
    arguments: cloneApprovalArguments(approvedArguments),
    bindingHash,
    nonce,
    expiresAt,
  };

  const rejected: ApprovalHoldResult = {
    approved: false,
    bindingHash,
    approvedArguments,
    expiresAt,
  };

  let rawDecision: unknown;
  try {
    rawDecision = await withTimeout(config.request(payload), config.timeoutMs);
  } catch {
    return rejected;
  }

  if (Date.now() > expiresAt) {
    return rejected;
  }
  if (!isApprovalDecision(rawDecision) || rawDecision.decision !== 'approve') {
    return rejected;
  }
  if (!approverAllowed(config, rawDecision, payload, expiresAt)) {
    return rejected;
  }
  if (rawDecision.nonce !== nonce || rawDecision.bindingHash !== bindingHash) {
    return rejected;
  }
  if (runtime.usedNonces.has(nonce)) {
    return rejected;
  }
  runtime.usedNonces.add(nonce);
  return {
    approved: true,
    bindingHash,
    approvedArguments,
    expiresAt,
  };
}

/**
 * Recompute the binding hash from the arguments that are about to execute.
 * Any mutation of the live call or the frozen snapshot fails closed.
 */
export function approvalBindingStillValid(
  request: Omit<ApprovalRequest, 'bindingHash' | 'nonce'>,
  expectedHash: string,
  liveArguments: Record<string, unknown>,
  approvedArguments: Record<string, unknown>,
  expiresAt?: number,
): boolean {
  const boundExpiry = expiresAt ?? request.expiresAt;
  if (boundExpiry !== undefined && Date.now() > boundExpiry) {
    return false;
  }
  const liveHash = computeApprovalBindingHash({
    ...request,
    arguments: liveArguments,
    ...(boundExpiry !== undefined ? { expiresAt: boundExpiry } : {}),
  });
  const frozenHash = computeApprovalBindingHash({
    ...request,
    arguments: approvedArguments,
    ...(boundExpiry !== undefined ? { expiresAt: boundExpiry } : {}),
  });
  return liveHash === expectedHash && frozenHash === expectedHash;
}

/** Whether this call should enter the approval hold. */
export function shouldHoldForApproval(
  config: ApprovalConfig | undefined,
  wouldInterrupt: boolean,
  isOutboundTool: boolean,
  highImpact = false,
): boolean {
  if (config === undefined || config.mode === 'off') {
    return false;
  }
  if (config.mode === 'always-outbound') {
    return isOutboundTool;
  }
  if (config.mode === 'high-impact') {
    return highImpact;
  }
  if (!isOutboundTool) {
    return false;
  }
  return wouldInterrupt;
}

/** Default approval timeout for the protect preset (5 minutes). */
export const DEFAULT_APPROVAL_TIMEOUT_MS = 300_000;
