/**
 * Collect tool definitions from framework tool objects so adapters can
 * declare trusted schemas without a second hand-written contract.
 */

import type { CerberusConfig } from '../types/config.js';
import { inferCapabilityClass, resolveCapabilityClass } from './classify.js';
import type { ToolDefinitionInput } from './declare.js';
import { resolvePreset } from './defaults.js';
import type { ToolCapabilityClass } from './types.js';

export interface FrameworkToolDefinitionSource {
  readonly name: string;
  readonly schema?: unknown;
  readonly parameters?: unknown;
  readonly description?: string;
}

function capabilityFor(
  toolName: string,
  outboundTools: readonly string[],
  config: CerberusConfig,
): ToolCapabilityClass | undefined {
  const explicit = config.policy?.toolClasses?.[toolName];
  if (explicit !== undefined) {
    return explicit;
  }
  const resolved = resolveCapabilityClass({
    toolName,
    outboundTools,
    ...(config.policy?.toolClasses !== undefined ? { toolClasses: config.policy.toolClasses } : {}),
    ...(config.policy?.toolContracts !== undefined
      ? { toolContracts: config.policy.toolContracts }
      : {}),
    ...(config.trustOverrides !== undefined ? { trustOverrides: config.trustOverrides } : {}),
  });
  if (resolved !== 'unclassified') {
    return resolved;
  }
  if (outboundTools.includes(toolName)) {
    return 'outbound';
  }
  if (resolvePreset(config.policy) === 'starter') {
    const split = toolName.lastIndexOf('::');
    const operation = split >= 0 ? toolName.slice(split + 2) : toolName;
    const outboundNames =
      outboundTools.includes(toolName) || outboundTools.includes(operation)
        ? [operation]
        : outboundTools;
    const inferred = inferCapabilityClass(operation, outboundNames);
    if (inferred !== 'unclassified') {
      return inferred;
    }
    return 'unclassified';
  }
  return undefined;
}

/** Build tool definitions from framework objects that already carry a schema. */
export function definitionsFromFrameworkTools(
  tools: readonly FrameworkToolDefinitionSource[],
  config: CerberusConfig,
  outboundTools: readonly string[],
): ToolDefinitionInput[] {
  const existing = new Set([
    ...(config.policy?.toolSchemas ?? []).map((schema) => schema.toolName),
    ...(config.policy?.toolDefinitions ?? []).map((definition) => definition.toolName),
  ]);
  const out: ToolDefinitionInput[] = [];
  for (const tool of tools) {
    if (existing.has(tool.name)) {
      continue;
    }
    const parameters = tool.schema ?? tool.parameters;
    if (parameters === undefined) {
      continue;
    }
    const capability = capabilityFor(tool.name, outboundTools, config);
    if (capability === undefined) {
      continue;
    }
    out.push({
      toolName: tool.name,
      capability,
      parameters,
    });
  }
  return out;
}

/** Merge framework-derived definitions into a Cerberus config. */
export function withFrameworkToolDefinitions(
  config: CerberusConfig,
  tools: readonly FrameworkToolDefinitionSource[],
  outboundTools: readonly string[],
): CerberusConfig {
  const generated = definitionsFromFrameworkTools(tools, config, outboundTools);
  if (generated.length === 0) {
    return config;
  }
  return {
    ...config,
    policy: {
      ...config.policy,
      toolDefinitions: [...(config.policy?.toolDefinitions ?? []), ...generated],
    },
  };
}
