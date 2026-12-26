/**
 * Capability classification for the PDP.
 *
 * Inference is a conservative first guess from the tool name. Explicit
 * `toolClasses`, outbound lists, and host contracts win. Unclassified
 * tools that look mutating default to a hold under the protect preset.
 */

import type { ToolCapabilityClass, ToolExecutionContract } from './types.js';

const OUTBOUND_RE =
  /(^|[^a-z])(send|email|mail|post|publish|upload|webhook|notify|sms|slack|dispatch|forward|transmit|export|submit|deliver)([^a-z]|$)/i;
const EXECUTE_RE =
  /(^|[^a-z])(shell|bash|zsh|cmd|exec|execute|eval|spawn|system|subprocess|runscript|run_shell|runshell|python|node|ruby|perl|powershell)([^a-z]|$)/i;
const IDENTITY_RE =
  /(^|[^a-z])(iam|sudo|impersonat|assume[-_]?role|grant|revoke|permission|credential|oauth|token|passwd|password|rbac|acl)([^a-z]|$)/i;
const FINANCIAL_RE =
  /(^|[^a-z])(pay|payment|transfer|wire|invoice|refund|charge|payout|billing|checkout)([^a-z]|$)/i;
const WRITE_RE =
  /(^|[^a-z])(write|update|delete|remove|put|patch|create|insert|drop|truncate|mutate|save|upload)([^a-z]|$)/i;
const MEMORY_RE = /(^|[^a-z])(memory|remember|recall)([^a-z]|$)/i;
const UNTRUSTED_RE =
  /(^|[^a-z])(fetch|http|https|url|web|browse|scrape|crawl|download|search|rss|feed|external)([^a-z]|$)/i;
const PRIVATE_RE =
  /(^|[^a-z])(read|query|db|database|record|file|lookup|load|list|find|select|retrieve|customer|account|secret|vault|sql)([^a-z]|$)/i;

function normalize(toolName: string, description?: string): string {
  const split = toolName.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]/g, ' ');
  return `${split} ${description ?? ''}`.toLowerCase();
}

/** Infer a capability class from the tool name and optional description. */
export function inferCapabilityClass(
  toolName: string,
  outboundTools: readonly string[],
  description?: string,
): ToolCapabilityClass {
  if (outboundTools.includes(toolName)) {
    return 'outbound';
  }
  const hay = normalize(toolName, description);
  if (OUTBOUND_RE.test(hay) || OUTBOUND_RE.test(toolName)) {
    return 'outbound';
  }
  if (EXECUTE_RE.test(hay) || EXECUTE_RE.test(toolName)) {
    return 'execute-code';
  }
  if (IDENTITY_RE.test(hay)) {
    return 'identity';
  }
  if (FINANCIAL_RE.test(hay)) {
    return 'financial';
  }
  if (MEMORY_RE.test(hay)) {
    return 'memory';
  }
  if (WRITE_RE.test(hay)) {
    return 'write';
  }
  if (UNTRUSTED_RE.test(hay)) {
    return 'read-untrusted';
  }
  if (PRIVATE_RE.test(hay)) {
    return 'read-private';
  }
  return 'unclassified';
}

/** Resolve the capability class, preferring explicit config over inference. */
export function resolveCapabilityClass(input: {
  readonly toolName: string;
  readonly outboundTools: readonly string[];
  readonly toolClasses?: Readonly<Record<string, ToolCapabilityClass>>;
  readonly toolContracts?: readonly ToolExecutionContract[];
  readonly description?: string;
}): ToolCapabilityClass {
  const explicit = input.toolClasses?.[input.toolName];
  if (explicit !== undefined) {
    return explicit;
  }
  const contract = input.toolContracts?.find((entry) => entry.toolName === input.toolName);
  if (contract !== undefined) {
    return contract.capability;
  }
  return inferCapabilityClass(input.toolName, input.outboundTools, input.description);
}

/** High-impact classes require approval by default under the protect preset. */
export function isHighImpactClass(capability: ToolCapabilityClass): boolean {
  return (
    capability === 'execute-code' ||
    capability === 'identity' ||
    capability === 'financial' ||
    capability === 'write' ||
    capability === 'outbound' ||
    capability === 'unclassified'
  );
}

/** Side-effecting classes must be decided before the executor runs. */
export function isSideEffectingClass(capability: ToolCapabilityClass): boolean {
  return (
    capability === 'execute-code' ||
    capability === 'identity' ||
    capability === 'financial' ||
    capability === 'write' ||
    capability === 'outbound' ||
    capability === 'memory' ||
    capability === 'unclassified'
  );
}
