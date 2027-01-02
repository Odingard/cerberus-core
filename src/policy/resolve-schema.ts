/**
 * Resolve the trusted schema for a tool from explicit declarations,
 * a verified signed-in connector, or a pinned MCP server and tool.
 */

import { resolveCatalogSchema } from './catalog.js';
import { schemasFromPolicyDefinitions } from './declare.js';
import { findToolSchema, type ToolPolicySchema } from './schema.js';
import type { PolicyConfig } from './types.js';

function mcpPinRejected(toolName: string, policy: PolicyConfig | undefined): boolean {
  const mcpPin = policy?.mcpPins?.find((pin) => pin.toolName === toolName);
  if (mcpPin === undefined) {
    return false;
  }
  const presented = policy?.mcpPresentedHashes?.[toolName];
  return (
    policy?.mcpVerifier?.(mcpPin) !== true ||
    presented === undefined ||
    presented !== mcpPin.schemaHash ||
    mcpPin.toolName !== toolName
  );
}

/** Resolve a trusted schema. Undefined means the tool has no trusted schema. */
export function resolveToolSchema(
  toolName: string,
  policy: PolicyConfig | undefined,
): ToolPolicySchema | undefined {
  if (mcpPinRejected(toolName, policy)) {
    return undefined;
  }
  const declared = findToolSchema(toolName, policy?.toolSchemas);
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
  if (declared !== undefined) {
    if (resolved === undefined) {
      return declared;
    }
    return {
      ...declared,
      ...(declared.connectorId === undefined && resolved.connectorId !== undefined
        ? { connectorId: resolved.connectorId }
        : {}),
      ...(declared.operation === undefined && resolved.operation !== undefined
        ? { operation: resolved.operation }
        : {}),
      ...(declared.confidentiality === undefined && resolved.confidentiality !== undefined
        ? { confidentiality: resolved.confidentiality }
        : {}),
      ...(declared.contentTrust === undefined && resolved.contentTrust !== undefined
        ? { contentTrust: resolved.contentTrust }
        : {}),
      ...(declared.customerVisibleFields === undefined &&
      resolved.customerVisibleFields !== undefined
        ? { customerVisibleFields: resolved.customerVisibleFields }
        : {}),
    };
  }
  if (resolved !== undefined) {
    return { ...resolved, toolName };
  }
  const configured =
    mcpPin !== undefined ||
    mapped !== undefined ||
    connector !== undefined ||
    policy?.mcpPresentedHashes?.[toolName] !== undefined;
  if (configured) {
    return undefined;
  }
  return findToolSchema(toolName, schemasFromPolicyDefinitions(policy?.toolDefinitions));
}
