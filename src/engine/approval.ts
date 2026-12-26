/**
 * Argument-bound approval hold for guarded outbound calls.
 *
 * When configured, an outbound call that would be interrupted — or every
 * outbound call in `always-outbound` mode — waits for an approval decision
 * bound to the exact session, agent, tool, arguments, and turn. Approve
 * releases that call once. Deny, timeout, callback error, hash mismatch, or
 * nonce reuse blocks.
 */

import { createHash, randomBytes } from 'node:crypto';

import type { ApprovalConfig, ApprovalDecision, ApprovalRequest } from '../types/config.js';

/** In-memory record of approval nonces already consumed by this guard. */
export interface ApprovalRuntime {
  readonly usedNonces: Set<string>;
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
}): string {
  return createHash('sha256')
    .update(
      canonicalApprovalJson({
        sessionId: input.sessionId,
        agentId: input.agentId ?? null,
        toolName: input.toolName,
        arguments: input.arguments,
        turnId: input.turnId,
      }),
      'utf8',
    )
    .digest('hex');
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

/**
 * Ask the configured callback for a decision and fail closed unless the
 * decision approves this exact binding hash and an unused nonce.
 */
export async function requestApprovalHold(
  config: ApprovalConfig,
  runtime: ApprovalRuntime,
  request: Omit<ApprovalRequest, 'bindingHash' | 'nonce'>,
): Promise<boolean> {
  const nonce = randomNonce();
  const bindingHash = computeApprovalBindingHash(request);
  const payload: ApprovalRequest = {
    ...request,
    bindingHash,
    nonce,
  };

  let decision: ApprovalDecision;
  try {
    decision = await withTimeout(config.request(payload), config.timeoutMs);
  } catch {
    return false;
  }

  if (decision.decision !== 'approve') {
    return false;
  }
  if (decision.nonce !== nonce || decision.bindingHash !== bindingHash) {
    return false;
  }
  if (runtime.usedNonces.has(nonce)) {
    return false;
  }
  runtime.usedNonces.add(nonce);
  return true;
}

/** Whether this outbound assessment should enter the approval hold. */
export function shouldHoldForApproval(
  config: ApprovalConfig | undefined,
  wouldInterrupt: boolean,
): boolean {
  if (config === undefined || config.mode === 'off') {
    return false;
  }
  if (config.mode === 'always-outbound') {
    return true;
  }
  return wouldInterrupt;
}
