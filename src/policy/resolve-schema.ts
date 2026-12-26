/**
 * Resolve the trusted schema for a tool from explicit declarations,
 * the built-in connector catalog, or a pinned MCP server.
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
      ? policy?.connectors?.find(
          (entry) => entry.verified && entry.connectorId === mapped.connectorId,
        )
      : policy?.connectors?.find(
          (entry) => entry.verified && toolName.startsWith(`${entry.connectorId}.`),
        );
  const mcpPin = policy?.mcpPins?.find((pin) => pin.verified);
  const catalogName = mapped !== undefined ? `${mapped.connectorId}.${mapped.operation}` : toolName;
  const resolved = resolveCatalogSchema({
    toolName: catalogName,
    ...(connector !== undefined ? { connector } : {}),
    ...(mapped?.operation !== undefined ? { operation: mapped.operation } : {}),
    ...(mcpPin !== undefined ? { mcpPin } : {}),
    ...(mcpPin !== undefined ? { presentedSchemaHash: mcpPin.schemaHash } : {}),
  });
  if (resolved === undefined) {
    return undefined;
  }
  return { ...resolved, toolName };
}
