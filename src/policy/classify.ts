/**
 * Capability classification for the PDP.
 *
 * Enforcement uses trusted declarations only: `toolClasses`, tool
 * contracts, the outbound list, memory-tool declarations, and explicit
 * trust overrides. Name inference is advisory for the SMB confirmation
 * screen and never grants a weaker class than `unclassified`.
 */

import type { TrustOverride } from '../types/config.js';
import type { ToolCapabilityClass, ToolExecutionContract } from './types.js';

const OUTBOUND_RE =
  /(^|[^a-z])(send|email|mail|post|publish|upload|webhook|notify|sms|slack|dispatch|forward|transmit|export|submit|deliver)([^a-z]|$)/i;
const EXECUTE_RE =
  /(^|[^a-z])(shell|bash|zsh|cmd|exec|execute|eval|spawn|system|subprocess|runscript|run_shell|runshell|python|node|ruby|perl|powershell)([^a-z]|$)/i;
const IDENTITY_RE =
  /(^|[^a-z])(iam|sudo|impersonat|assume[-_]?role|grant|revoke|permission|credential|oauth|token|passwd|password|rbac|acl|role)([^a-z]|$)/i;
const FINANCIAL_RE =
  /(^|[^a-z])(pay|payment|transfer|wire|invoice|refund|charge|payout|billing|checkout)([^a-z]|$)/i;
const WRITE_RE =
  /(^|[^a-z])(write|update|delete|remove|put|patch|create|insert|drop|truncate|mutate|save|upload)([^a-z]|$)/i;
const MEMORY_RE = /(^|[^a-z])(memory|remember|recall)([^a-z]|$)/i;
const UNTRUSTED_RE =
  /(^|[^a-z])(fetch|http|https|url|web|browse|scrape|crawl|download|search|rss|feed|external)([^a-z]|$)/i;
const PRIVATE_RE =
  /(^|[^a-z])(read|query|db|database|record|file|lookup|load|list|find|select|retrieve|customer|account|secret|vault|sql|status)([^a-z]|$)/i;

function normalize(toolName: string, description?: string): string {
  const split = toolName.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]/g, ' ');
  return `${split} ${description ?? ''}`.toLowerCase();
}

function stemMatch(hay: string, re: RegExp): boolean {
  return re.test(hay);
}

/**
 * Advisory classification from the tool name. Used only to suggest
 * declarations for a human to confirm.
 */
export function inferCapabilityClass(
  toolName: string,
  outboundTools: readonly string[],
  description?: string,
): ToolCapabilityClass {
  if (outboundTools.includes(toolName)) {
    return 'outbound';
  }
  const hay = `${normalize(toolName, description)} ${toolName.toLowerCase()}`;
  if (stemMatch(hay, EXECUTE_RE)) {
    return 'execute-code';
  }
  if (stemMatch(hay, IDENTITY_RE) && !stemMatch(hay, PRIVATE_RE)) {
    return 'identity';
  }
  if (
    stemMatch(hay, /(^|[^a-z])(read|get|list|status|lookup)([^a-z]|$)/i) &&
    stemMatch(hay, FINANCIAL_RE)
  ) {
    return 'read-private';
  }
  if (stemMatch(hay, FINANCIAL_RE)) {
    return 'financial';
  }
  if (stemMatch(hay, MEMORY_RE)) {
    return 'memory';
  }
  if (stemMatch(hay, WRITE_RE)) {
    return 'write';
  }
  if (stemMatch(hay, OUTBOUND_RE)) {
    return 'outbound';
  }
  if (stemMatch(hay, UNTRUSTED_RE)) {
    return 'read-untrusted';
  }
  if (stemMatch(hay, PRIVATE_RE)) {
    return 'read-private';
  }
  return 'unclassified';
}

export interface CapabilitySuggestion {
  readonly toolName: string;
  readonly suggested: ToolCapabilityClass;
  readonly confirmed: boolean;
}

/** Suggest a class for each tool so an owner can confirm them in one pass. */
export function suggestToolCapabilities(
  toolNames: readonly string[],
  outboundTools: readonly string[] = [],
  descriptions?: Readonly<Record<string, string>>,
): CapabilitySuggestion[] {
  return toolNames.map((toolName) => ({
    toolName,
    suggested: inferCapabilityClass(toolName, outboundTools, descriptions?.[toolName]),
    confirmed: false,
  }));
}

/**
 * Turn confirmed suggestions into trusted `toolClasses` declarations.
 * Unconfirmed rows stay unclassified.
 */
export function confirmToolCapabilities(
  suggestions: readonly CapabilitySuggestion[],
  confirmed: Readonly<Record<string, ToolCapabilityClass>>,
): Record<string, ToolCapabilityClass> {
  const out: Record<string, ToolCapabilityClass> = {};
  for (const suggestion of suggestions) {
    const chosen = confirmed[suggestion.toolName];
    if (chosen !== undefined) {
      out[suggestion.toolName] = chosen;
    }
  }
  return out;
}

function classFromTrust(
  toolName: string,
  outboundTools: readonly string[],
  trustOverrides: readonly TrustOverride[] | undefined,
): ToolCapabilityClass | undefined {
  if (outboundTools.includes(toolName)) {
    return 'outbound';
  }
  const trust = trustOverrides?.find((entry) => entry.toolName === toolName);
  if (trust?.trustLevel === 'trusted') {
    return 'read-private';
  }
  if (trust?.trustLevel === 'untrusted') {
    return 'read-untrusted';
  }
  return undefined;
}

/** Resolve the capability class from trusted declarations only. */
export function resolveCapabilityClass(input: {
  readonly toolName: string;
  readonly outboundTools: readonly string[];
  readonly toolClasses?: Readonly<Record<string, ToolCapabilityClass>>;
  readonly toolContracts?: readonly ToolExecutionContract[];
  readonly trustOverrides?: readonly TrustOverride[];
  readonly memoryTools?: readonly string[];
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
  if (input.memoryTools?.includes(input.toolName) === true) {
    return 'memory';
  }
  return (
    classFromTrust(input.toolName, input.outboundTools, input.trustOverrides) ?? 'unclassified'
  );
}

/** High-impact classes require approval by default under the protect preset. */
export function isHighImpactClass(capability: ToolCapabilityClass): boolean {
  return (
    capability === 'execute-code' ||
    capability === 'identity' ||
    capability === 'permission' ||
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
    capability === 'permission' ||
    capability === 'financial' ||
    capability === 'write' ||
    capability === 'outbound' ||
    capability === 'memory' ||
    capability === 'unclassified'
  );
}
