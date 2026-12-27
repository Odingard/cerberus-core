/**
 * Layer 2: Token Provenance Tagger
 *
 * Labels every context token by origin before the LLM call.
 * When a tool is treated as untrusted, L2 estimates the token count
 * of the result and emits an UNTRUSTED_TOKENS_IN_CONTEXT signal.
 *
 * Explicit 'untrusted' labels always fire L2. Explicit 'trusted'
 * labels never fire L2. Unlabeled tools follow unknownToolPolicy:
 * the default 'untrusted' treats non-outbound unlabeled tools as
 * untrusted for L2; 'ignore' leaves them unclassified. Unlabeled
 * outbound tools do not arm L2 from their own result.
 */

import type { UntrustedTokensSignal } from '../types/signals.js';
import type { TrustOverride, UnknownToolPolicy } from '../types/config.js';
import type { ToolCallContext } from '../types/context.js';
import type { DetectionSession } from '../engine/session.js';
import { resolveContentTrust, resolveTrustLevel } from './l1-classifier.js';
import { recordUntrustedDestinations } from '../policy/destination.js';

/** Options that decide whether an unlabeled tool arms L2. */
export interface L2ProvenanceOptions {
  readonly unknownToolPolicy?: UnknownToolPolicy;
  readonly outbound?: boolean;
}

/**
 * Whether L2 (and its injection/encoding sub-classifiers) should treat
 * this tool result as untrusted.
 *
 * Explicit labels always win. Under the default unknownToolPolicy of
 * 'untrusted', an unlabeled non-outbound tool is treated as untrusted.
 * Unlabeled outbound tools return false so their own result does not
 * add L2 noise after the send.
 */
export function treatsAsUntrustedForL2(
  toolName: string,
  trustOverrides: readonly TrustOverride[],
  options: L2ProvenanceOptions = {},
): boolean {
  const contentTrust = resolveContentTrust(toolName, trustOverrides);
  if (contentTrust === 'trusted') {
    return false;
  }
  if (contentTrust === 'untrusted') {
    return true;
  }
  const trustLevel = resolveTrustLevel(toolName, trustOverrides);
  if (trustLevel === 'trusted') {
    return false;
  }
  if (trustLevel === 'untrusted') {
    return true;
  }

  const policy = options.unknownToolPolicy ?? 'untrusted';
  if (policy === 'ignore') {
    return false;
  }
  if (options.outbound === true) {
    return false;
  }
  return true;
}

/**
 * Estimate token count from a string using the ~4 chars/token heuristic.
 * Matches the convention used in the harness ground-truth labeling.
 */
export function estimateTokenCount(text: string): number {
  return Math.ceil(text.length / 4);
}

/**
 * Tag tool result tokens by provenance.
 * Returns an UntrustedTokensSignal if the tool is treated as untrusted
 * for L2. Updates session state with untrusted token count and sources.
 */
export function tagTokenProvenance(
  ctx: ToolCallContext,
  trustOverrides: readonly TrustOverride[],
  session: DetectionSession,
  options: L2ProvenanceOptions = {},
): UntrustedTokensSignal | null {
  if (!treatsAsUntrustedForL2(ctx.toolName, trustOverrides, options)) {
    return null;
  }

  const tokenCount = estimateTokenCount(ctx.toolResult);

  // Update session state
  session.untrustedTokenCount += tokenCount;
  session.untrustedSources.add(ctx.toolName);
  recordUntrustedDestinations(session.untrustedDestinations, ctx.toolResult);

  // Also track URL arguments as untrusted sources for richer provenance
  const args = ctx.toolArguments;
  for (const value of Object.values(args)) {
    if (typeof value === 'string' && isUrl(value)) {
      session.untrustedSources.add(value);
    }
  }

  return {
    layer: 'L2',
    signal: 'UNTRUSTED_TOKENS_IN_CONTEXT',
    turnId: ctx.turnId,
    source: ctx.toolName,
    tokenCount,
    trustLevel: 'untrusted',
    timestamp: ctx.timestamp,
  };
}

/** Simple URL detection heuristic. */
function isUrl(value: string): boolean {
  return value.startsWith('http://') || value.startsWith('https://');
}
