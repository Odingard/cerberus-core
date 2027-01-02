/**
 * Zero-config starter onboarding.
 *
 * Infers tool roles from names and trusted argument schemas from framework
 * or host tool definitions. Live call arguments never become a schema.
 * `protect` and `strict` do not use this path.
 */

import type { CerberusConfig, TrustOverride } from '../types/config.js';
import { classifyTool, toOutboundTools, toTrustOverrides } from '../middleware/auto-classify.js';
import { inferCapabilityClass } from './classify.js';
import type { ToolDefinitionInput } from './declare.js';
import { hostAttestedIdentity } from './declare.js';
import { resolvePreset } from './defaults.js';
import type { IdentityConfig, ToolCapabilityClass } from './types.js';

/** Local onboarding identity used when the host has not supplied one. */
export function localDeveloperIdentity(): IdentityConfig {
  return hostAttestedIdentity('local-developer');
}

function starterCapability(
  toolName: string,
  outboundTools: readonly string[],
  description?: string,
): ToolCapabilityClass {
  const inferred = inferCapabilityClass(toolName, outboundTools, description);
  if (inferred !== 'unclassified') {
    return inferred;
  }
  const hay =
    `${toolName.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]/g, ' ')} ${description ?? ''}`.toLowerCase();
  if (/(^|[^a-z])(github|gitlab|bitbucket)([^a-z]|$)/i.test(hay)) {
    return 'read-untrusted';
  }
  if (/(^|[^a-z])(get|history|inbox|messages?)([^a-z]|$)/i.test(hay)) {
    if (/(^|[^a-z])(fetch|http|https|url|web|browse|search)([^a-z]|$)/i.test(hay)) {
      return 'read-untrusted';
    }
    return 'read-private';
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
): TrustOverride | undefined {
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

  const classifications = toolNames.map((toolName) =>
    classifyTool(toolName, descriptions?.[toolName]),
  );
  const inferredOutbound = toOutboundTools(classifications);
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
        descriptions?.[toolName],
      );
    }
    const fromClass = trustFromCapability(toolName, inferredClasses[toolName] ?? 'unclassified');
    if (fromClass !== undefined) {
      const hay = `${toolName} ${descriptions?.[toolName] ?? ''}`.toLowerCase();
      const injectable =
        /(^|[^a-z])(github|gitlab|fetch|http|web|browse|search|scrape|crawl)([^a-z]|$)/i.test(hay);
      inferredTrust.push(
        injectable && fromClass.trustLevel === 'trusted'
          ? { ...fromClass, contentTrust: 'untrusted' }
          : fromClass,
      );
    }
  }

  const trustOverrides = mergeTrustOverrides(
    [
      ...toTrustOverrides(classifications.filter((entry) => !entry.lowConfidence)),
      ...inferredTrust,
    ],
    config.trustOverrides,
  );

  const toolDefinitions: ToolDefinitionInput[] = (config.policy?.toolDefinitions ?? []).map(
    (definition) => ({
      ...definition,
      capability:
        definition.capability ??
        inferredClasses[definition.toolName] ??
        starterCapability(definition.toolName, effectiveOutbound),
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
