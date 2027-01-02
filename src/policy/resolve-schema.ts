/**
 * Resolve the trusted schema for a tool from explicit declarations,
 * a verified signed-in connector, or a pinned MCP server and tool.
 */

import { resolveCatalogSchema } from './catalog.js';
import { schemasFromPolicyDefinitions } from './declare.js';
import { findToolSchema, type ToolPolicySchema } from './schema.js';
import type { PolicyConfig } from './types.js';

/** Resolve a trusted schema. Undefined means the tool has no trusted schema. */
export function resolveToolSchema(
  toolName: string,
  policy: PolicyConfig | undefined,
): ToolPolicySchema | undefined {
  const explicit =
    findToolSchema(toolName, policy?.toolSchemas) ??
    findToolSchema(toolName, schemasFromPolicyDefinitions(policy?.toolDefinitions));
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
  if (explicit !== undefined) {
    if (resolved === undefined) {
      return explicit;
    }
    return {
      ...explicit,
      ...(explicit.connectorId === undefined && resolved.connectorId !== undefined
        ? { connectorId: resolved.connectorId }
        : {}),
      ...(explicit.operation === undefined && resolved.operation !== undefined
        ? { operation: resolved.operation }
        : {}),
      ...(explicit.confidentiality === undefined && resolved.confidentiality !== undefined
        ? { confidentiality: resolved.confidentiality }
        : {}),
      ...(explicit.contentTrust === undefined && resolved.contentTrust !== undefined
        ? { contentTrust: resolved.contentTrust }
        : {}),
      ...(explicit.customerVisibleFields === undefined &&
      resolved.customerVisibleFields !== undefined
        ? { customerVisibleFields: resolved.customerVisibleFields }
        : {}),
    };
  }
  if (resolved === undefined) {
    return undefined;
  }
  return { ...resolved, toolName };
}
