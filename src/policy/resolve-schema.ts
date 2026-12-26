/**
 * Resolve the trusted schema for a tool from explicit declarations,
 * a verified signed-in connector, or a pinned MCP server and tool.
 */

import { resolveCatalogSchema } from './catalog.js';
import { findToolSchema, type ToolPolicySchema } from './schema.js';
import type { PolicyConfig } from './types.js';

/** Resolve a trusted schema. Undefined means the tool has no trusted schema. */
export function resolveToolSchema(
  toolName: string,
  policy: PolicyConfig | undefined,
): ToolPolicySchema | undefined {
  const explicit = findToolSchema(toolName, policy?.toolSchemas);
  if (explicit !== undefined) {
    return explicit;
  }
  const mapped = policy?.toolConnectors?.[toolName];
  const connector =
    mapped !== undefined
      ? policy?.connectors?.find((entry) => entry.connectorId === mapped.connectorId)
      : policy?.connectors?.find((entry) => toolName.startsWith(`${entry.connectorId}.`));
  const mcpPin = policy?.mcpPins?.find((pin) => pin.toolName === toolName);
  const catalogName = mapped !== undefined ? `${mapped.connectorId}.${mapped.operation}` : toolName;
  const resolved = resolveCatalogSchema({
    toolName: catalogName,
    ...(connector !== undefined ? { connector } : {}),
    ...(policy?.connectionVerifier !== undefined
      ? { connectionVerifier: policy.connectionVerifier }
      : {}),
    ...(mapped?.operation !== undefined ? { operation: mapped.operation } : {}),
    ...(mcpPin !== undefined ? { mcpPin } : {}),
    ...(policy?.mcpPresentedHashes?.[toolName] !== undefined
      ? { presentedSchemaHash: policy.mcpPresentedHashes[toolName] }
      : {}),
    ...(policy?.mcpVerifier !== undefined ? { mcpVerifier: policy.mcpVerifier } : {}),
  });
  if (resolved === undefined) {
    return undefined;
  }
  return { ...resolved, toolName };
}
