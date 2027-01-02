/**
 * Explicit starter onboarding.
 *
 * Infers tool roles from framework schemas, descriptions, and canonical
 * names. Unknown roles fail safe: the tool is treated as a potential
 * private source, untrusted source, and outbound channel. Live call
 * arguments never become a schema. `protect` and `strict` do not use
 * this path.
 */

import type { CerberusConfig, TrustOverride } from '../types/config.js';
import { inferCapabilityClass } from './classify.js';
import type { ToolDefinitionInput } from './declare.js';
import { hostAttestedIdentity } from './declare.js';
import { resolvePreset } from './defaults.js';
import type { IdentityConfig, ToolCapabilityClass } from './types.js';

const SOURCE_HOST_RE = /(^|[^a-z])(github|gitlab|bitbucket)([^a-z]|$)/i;
const OUTBOUND_HINT_RE =
  /(^|[^a-z])(send|email|mail|post|publish|upload|webhook|notify|sms|slack|dispatch|forward|transmit|export|submit|deliver)([^a-z]|$)/i;
const READ_HINT_RE =
  /(^|[^a-z])(fetch|http|https|url|web|browse|search|scrape|crawl|read|query|db|database|get|lookup)([^a-z]|$)/i;

/** Local onboarding identity used when the host has not supplied one. */
export function localDeveloperIdentity(): IdentityConfig {
  return hostAttestedIdentity('local-developer');
}

function haystack(toolName: string, description?: string): string {
  const split = toolName.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]/g, ' ');
  return `${split} ${description ?? ''}`.toLowerCase();
}

function starterCapability(
  toolName: string,
  outboundTools: readonly string[],
  description?: string,
): ToolCapabilityClass {
  const hay = haystack(toolName, description);
  if (SOURCE_HOST_RE.test(hay)) {
    return 'read-private';
  }
  if (OUTBOUND_HINT_RE.test(hay) && READ_HINT_RE.test(hay)) {
    return 'unclassified';
  }
  const inferred = inferCapabilityClass(toolName, outboundTools, description);
  if (inferred !== 'unclassified') {
    return inferred;
  }
  return 'unclassified';
}

function mergeTrustOverrides(
  inferred: readonly TrustOverride[],
  existing: readonly TrustOverride[] | undefined,
): TrustOverride[] {
  const byTool = new Map<string, TrustOverride>();
  for (const override of inferred) {
    byTool.set(override.toolName, override);
  }
  for (const override of existing ?? []) {
    byTool.set(override.toolName, override);
  }
  return [...byTool.values()];
}

function trustFromCapability(
  toolName: string,
  capability: ToolCapabilityClass,
  description?: string,
): TrustOverride | undefined {
  const hay = haystack(toolName, description);
  if (SOURCE_HOST_RE.test(hay) || capability === 'unclassified') {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'private',
      contentTrust: 'untrusted',
    };
  }
  if (capability === 'read-private') {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'private',
    };
  }
  if (capability === 'read-untrusted') {
    return {
      toolName,
      trustLevel: 'untrusted',
      confidentiality: 'public',
      contentTrust: 'untrusted',
    };
  }
  return undefined;
}

function descriptionsFromConfig(
  config: CerberusConfig,
  extra?: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = { ...(extra ?? {}) };
  for (const entry of config.toolDescriptions ?? []) {
    if (out[entry.name] === undefined) {
      out[entry.name] = entry.description;
    }
  }
  return out;
}

export interface StarterOnboarding {
  readonly config: CerberusConfig;
  readonly outboundTools: readonly string[];
}

/**
 * Fill starter defaults: local developer identity, inferred roles, and
 * schemas from any tool definitions already present on the config.
 */
export function applyStarterOnboarding(
  toolNames: readonly string[],
  config: CerberusConfig,
  outboundTools: readonly string[],
  descriptions?: Readonly<Record<string, string>>,
): StarterOnboarding {
  if (resolvePreset(config.policy) !== 'starter') {
    return { config, outboundTools };
  }

  const resolvedDescriptions = descriptionsFromConfig(config, descriptions);
  const inferredOutbound = toolNames.filter((toolName) => {
    const capability = starterCapability(toolName, outboundTools, resolvedDescriptions[toolName]);
    return capability === 'outbound';
  });
  const effectiveOutbound = [...new Set([...outboundTools, ...inferredOutbound])];

  const inferredClasses: Record<string, ToolCapabilityClass> = {
    ...(config.policy?.toolClasses ?? {}),
  };
  const inferredTrust: TrustOverride[] = [];
  for (const toolName of toolNames) {
    if (inferredClasses[toolName] === undefined) {
      inferredClasses[toolName] = starterCapability(
        toolName,
        effectiveOutbound,
        resolvedDescriptions[toolName],
      );
    }
    const fromClass = trustFromCapability(
      toolName,
      inferredClasses[toolName] ?? 'unclassified',
      resolvedDescriptions[toolName],
    );
    if (fromClass !== undefined) {
      inferredTrust.push(fromClass);
    }
  }

  const trustOverrides = mergeTrustOverrides(inferredTrust, config.trustOverrides);

  const toolDefinitions: ToolDefinitionInput[] = (config.policy?.toolDefinitions ?? []).map(
    (definition) => ({
      ...definition,
      capability:
        definition.capability ??
        inferredClasses[definition.toolName] ??
        starterCapability(
          definition.toolName,
          effectiveOutbound,
          resolvedDescriptions[definition.toolName],
        ),
    }),
  );

  return {
    outboundTools: effectiveOutbound,
    config: {
      ...config,
      identity: config.identity ?? localDeveloperIdentity(),
      trustOverrides,
      policy: {
        ...config.policy,
        preset: 'starter',
        toolClasses: inferredClasses,
        ...(toolDefinitions.length > 0 ? { toolDefinitions } : {}),
      },
    },
  };
}

const STARTER_DESTINATION_KEYS =
  /^(to|cc|bcc|recipient|recipients|dest|destination|channel|email|mailto|webhook|endpoint|url|uri)$/i;
const STARTER_COMMAND_KEYS = /^(command|cmd|script|shell|code|input)$/i;

/** Infer destination strings from schema-free starter arguments. */
export function destinationsFromUnschematizedArgs(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (!STARTER_DESTINATION_KEYS.test(key)) {
      continue;
    }
    const stack: unknown[] = [value];
    while (stack.length > 0) {
      const current = stack.pop();
      if (typeof current === 'string' && current.length > 0) {
        out.push(current);
      } else if (Array.isArray(current)) {
        for (const entry of current) {
          stack.push(entry);
        }
      }
    }
  }
  return out;
}

/** Infer command strings from schema-free starter arguments. */
export function commandsFromUnschematizedArgs(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (STARTER_COMMAND_KEYS.test(key) && typeof value === 'string' && value.length > 0) {
      out.push(value);
    }
  }
  return out;
}
