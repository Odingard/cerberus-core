/**
 * Resolve the trusted schema for a tool from explicit declarations,
 * a verified signed-in connector, or a pinned MCP server and tool.
 */

import {
  catalogEntryForToolName,
  resolveCatalogSchema,
  type ConnectorIdentity,
} from './catalog.js';
import { schemasFromPolicyDefinitions } from './declare.js';
import { findToolSchema, type ToolPolicySchema } from './schema.js';
import {
  connectorOwnsTool,
  lookupNormalizedKey,
  toolNamesMatch,
  uniqueNormalizedMatch,
  type NormalizedLookup,
} from './tool-name.js';
import type { PolicyConfig } from './types.js';

function declaredSchema(
  toolName: string,
  schemas: readonly ToolPolicySchema[] | undefined,
): NormalizedLookup<ToolPolicySchema> {
  const exact = findToolSchema(toolName, schemas);
  if (exact !== undefined) {
    return exact;
  }
  return uniqueNormalizedMatch(schemas ?? [], (entry) => entry.toolName, toolName);
}

function mcpPinFor(
  toolName: string,
  policy: PolicyConfig | undefined,
): NormalizedLookup<NonNullable<PolicyConfig['mcpPins']>[number]> {
  return uniqueNormalizedMatch(policy?.mcpPins ?? [], (pin) => pin.toolName, toolName);
}

function mappedConnector(
  toolName: string,
  policy: PolicyConfig | undefined,
): NormalizedLookup<{ readonly connectorId: string; readonly operation: string }> {
  return lookupNormalizedKey(policy?.toolConnectors, toolName);
}

function presentedHash(
  toolName: string,
  policy: PolicyConfig | undefined,
): NormalizedLookup<string> {
  return lookupNormalizedKey(policy?.mcpPresentedHashes, toolName);
}

function connectorFor(
  toolName: string,
  mapped: { readonly connectorId: string; readonly operation: string } | undefined,
  policy: PolicyConfig | undefined,
): ConnectorIdentity | undefined {
  if (mapped !== undefined) {
    return policy?.connectors?.find((entry) =>
      toolNamesMatch(entry.connectorId, mapped.connectorId),
    );
  }
  const catalog = catalogEntryForToolName(toolName);
  if (catalog !== undefined) {
    const byCatalog = policy?.connectors?.find((entry) =>
      toolNamesMatch(entry.connectorId, catalog.connectorId),
    );
    if (byCatalog !== undefined) {
      return byCatalog;
    }
  }
  return policy?.connectors?.find((entry) => connectorOwnsTool(entry.connectorId, toolName));
}

function mcpPinRejected(toolName: string, policy: PolicyConfig | undefined): boolean {
  const mcpPin = mcpPinFor(toolName, policy);
  if (mcpPin === undefined) {
    return false;
  }
  if (mcpPin === 'ambiguous') {
    return true;
  }
  const presented = presentedHash(toolName, policy);
  return (
    policy?.mcpVerifier?.(mcpPin) !== true ||
    presented === undefined ||
    presented === 'ambiguous' ||
    presented !== mcpPin.schemaHash ||
    !toolNamesMatch(mcpPin.toolName, toolName)
  );
}

function toolIsConfigured(toolName: string, policy: PolicyConfig | undefined): boolean {
  const pin = mcpPinFor(toolName, policy);
  const mapped = mappedConnector(toolName, policy);
  const hash = presentedHash(toolName, policy);
  const catalog = catalogEntryForToolName(toolName);
  const connector = connectorFor(
    toolName,
    mapped !== undefined && mapped !== 'ambiguous' ? mapped : undefined,
    policy,
  );
  return (
    pin !== undefined ||
    mapped !== undefined ||
    hash !== undefined ||
    connector !== undefined ||
    (catalog !== undefined &&
      policy?.connectors?.some((entry) =>
        toolNamesMatch(entry.connectorId, catalog.connectorId),
      ) === true)
  );
}

const NO_POLICY = {};
const SCHEMA_CACHE = new WeakMap<object, Map<string, ToolPolicySchema | undefined>>();
const DEFINITION_SCHEMA_CACHE = new WeakMap<object, readonly ToolPolicySchema[] | undefined>();

function cachedDefinitionSchemas(
  policy: PolicyConfig | undefined,
): readonly ToolPolicySchema[] | undefined {
  const definitions = policy?.toolDefinitions;
  if (definitions === undefined) {
    return undefined;
  }
  if (DEFINITION_SCHEMA_CACHE.has(definitions)) {
    return DEFINITION_SCHEMA_CACHE.get(definitions);
  }
  const schemas = schemasFromPolicyDefinitions(definitions);
  DEFINITION_SCHEMA_CACHE.set(definitions, schemas);
  return schemas;
}

function resolveToolSchemaUncached(
  toolName: string,
  policy: PolicyConfig | undefined,
): ToolPolicySchema | undefined {
  if (mcpPinRejected(toolName, policy)) {
    return undefined;
  }
  const declared = declaredSchema(toolName, policy?.toolSchemas);
  if (declared === 'ambiguous') {
    return undefined;
  }
  const mappedLookup = mappedConnector(toolName, policy);
  if (mappedLookup === 'ambiguous') {
    return undefined;
  }
  const mapped = mappedLookup;
  const connector = connectorFor(toolName, mapped, policy);
  const pinLookup = mcpPinFor(toolName, policy);
  const mcpPin = pinLookup === 'ambiguous' ? undefined : pinLookup;
  const hashLookup = presentedHash(toolName, policy);
  const presentedSchemaHash = hashLookup === 'ambiguous' ? undefined : hashLookup;
  const catalog =
    catalogEntryForToolName(
      mapped !== undefined ? `${mapped.connectorId}.${mapped.operation}` : toolName,
    ) ?? catalogEntryForToolName(toolName);
  const catalogName =
    mapped !== undefined
      ? `${mapped.connectorId}.${mapped.operation}`
      : (catalog?.toolName ?? toolName);
  const resolved = resolveCatalogSchema({
    toolName: catalogName,
    ...(connector !== undefined ? { connector } : {}),
    ...(policy?.connectionVerifier !== undefined
      ? { connectionVerifier: policy.connectionVerifier }
      : {}),
    ...(mapped?.operation !== undefined
      ? { operation: mapped.operation }
      : catalog?.operation !== undefined
        ? { operation: catalog.operation }
        : {}),
    ...(mcpPin !== undefined ? { mcpPin } : {}),
    ...(presentedSchemaHash !== undefined ? { presentedSchemaHash } : {}),
    ...(policy?.mcpVerifier !== undefined ? { mcpVerifier: policy.mcpVerifier } : {}),
  });
  if (declared !== undefined) {
    const stamped = { ...declared, toolName };
    if (resolved === undefined) {
      return stamped;
    }
    return {
      ...stamped,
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
  // A pin, connector, or catalog match is a trust boundary. Do not let a
  // live adapter schema fill in when verified allowlist resolution fails.
  if (toolIsConfigured(toolName, policy)) {
    return undefined;
  }
  const inferred = declaredSchema(toolName, cachedDefinitionSchemas(policy));
  if (inferred === undefined || inferred === 'ambiguous') {
    return undefined;
  }
  return { ...inferred, toolName };
}

/** Resolve a trusted schema. Undefined means the tool has no trusted schema. */
export function resolveToolSchema(
  toolName: string,
  policy: PolicyConfig | undefined,
): ToolPolicySchema | undefined {
  const cacheKey = policy ?? NO_POLICY;
  let byName = SCHEMA_CACHE.get(cacheKey);
  if (byName === undefined) {
    byName = new Map();
    SCHEMA_CACHE.set(cacheKey, byName);
  }
  if (byName.has(toolName)) {
    return byName.get(toolName);
  }
  const resolved = resolveToolSchemaUncached(toolName, policy);
  byName.set(toolName, resolved);
  return resolved;
}
