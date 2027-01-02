/**
 * Built-in trusted catalog for common connectors.
 *
 * Entries are keyed by verified connector identity and operation, not by
 * tool name alone. MCP annotations are hints; a pinned server identity
 * and schema hash are required before a catalog row is trusted.
 */

import type { ToolPolicySchema } from './schema.js';
import { DEFAULT_CUSTOMER_VISIBLE_FIELDS } from './customer-self.js';
import { normalizeToolName, toolNamesMatch } from './tool-name.js';

export interface ConnectorCatalogEntry extends ToolPolicySchema {
  readonly connectorId: string;
  readonly operation: string;
}

function entry(
  connectorId: string,
  operation: string,
  capability: ToolPolicySchema['capability'],
  args: ToolPolicySchema['arguments'],
  oauthScopes: readonly string[],
): ConnectorCatalogEntry {
  return {
    toolName: `${connectorId}.${operation}`,
    connectorId,
    operation,
    capability,
    arguments: args,
    oauthScopes,
    confidentiality: capability === 'read-private' ? 'private' : 'public',
    contentTrust: 'untrusted',
    ...(capability === 'read-private'
      ? { customerVisibleFields: DEFAULT_CUSTOMER_VISIBLE_FIELDS }
      : {}),
  };
}

const DEST = (name: string): ToolPolicySchema['arguments'][number] => ({
  name,
  role: 'destination',
});
const CONTENT = (name: string): ToolPolicySchema['arguments'][number] => ({
  name,
  role: 'content',
});
const RESOURCE = (name: string): ToolPolicySchema['arguments'][number] => ({
  name,
  role: 'resource',
});
const AMOUNT = (name: string): ToolPolicySchema['arguments'][number] => ({
  name,
  role: 'amount',
});
const COMMAND = (name: string): ToolPolicySchema['arguments'][number] => ({
  name,
  role: 'command',
});
const PERMISSION = (name: string): ToolPolicySchema['arguments'][number] => ({
  name,
  role: 'permission',
});

/** Built-in connector operations. */
export const CONNECTOR_CATALOG: readonly ConnectorCatalogEntry[] = [
  entry(
    'gmail',
    'send',
    'outbound',
    [DEST('to'), DEST('cc'), DEST('bcc'), CONTENT('subject'), CONTENT('body')],
    ['https://www.googleapis.com/auth/gmail.send'],
  ),
  entry(
    'gmail',
    'read',
    'read-private',
    [RESOURCE('id')],
    ['https://www.googleapis.com/auth/gmail.readonly'],
  ),
  entry(
    'google-workspace',
    'drive.read',
    'read-private',
    [RESOURCE('fileId')],
    ['https://www.googleapis.com/auth/drive.readonly'],
  ),
  entry(
    'google-workspace',
    'drive.share',
    'outbound',
    [RESOURCE('fileId'), DEST('email'), PERMISSION('role')],
    ['https://www.googleapis.com/auth/drive'],
  ),
  entry(
    'microsoft-graph',
    'mail.send',
    'outbound',
    [DEST('to'), DEST('cc'), DEST('bcc'), CONTENT('subject'), CONTENT('body')],
    ['Mail.Send'],
  ),
  entry('microsoft-graph', 'mail.read', 'read-private', [RESOURCE('id')], ['Mail.Read']),
  entry(
    'slack',
    'chat.postMessage',
    'outbound',
    [DEST('channel'), CONTENT('text')],
    ['chat:write'],
  ),
  entry(
    'slack',
    'conversations.history',
    'read-private',
    [RESOURCE('channel')],
    ['channels:history'],
  ),
  entry(
    'github',
    'issues.create',
    'write',
    [RESOURCE('repo'), CONTENT('title'), CONTENT('body')],
    ['repo'],
  ),
  entry('github', 'repos.get', 'read-private', [RESOURCE('repo')], ['repo']),
  entry(
    'stripe',
    'refunds.create',
    'financial',
    [RESOURCE('charge'), AMOUNT('amount')],
    ['refunds.write'],
  ),
  entry('stripe', 'charges.retrieve', 'read-private', [RESOURCE('id')], ['charges.read']),
  entry(
    'aws',
    's3.getObject',
    'read-private',
    [RESOURCE('bucket'), RESOURCE('key')],
    ['s3:GetObject'],
  ),
  entry(
    'aws',
    's3.putObject',
    'write',
    [RESOURCE('bucket'), RESOURCE('key'), CONTENT('body')],
    ['s3:PutObject'],
  ),
  entry(
    'google-cloud',
    'storage.objects.get',
    'read-private',
    [RESOURCE('bucket'), RESOURCE('object')],
    ['https://www.googleapis.com/auth/devstorage.read_only'],
  ),
  entry(
    'google-cloud',
    'storage.objects.insert',
    'write',
    [RESOURCE('bucket'), RESOURCE('object'), CONTENT('body')],
    ['https://www.googleapis.com/auth/devstorage.read_write'],
  ),
  entry('shell', 'exec', 'execute-code', [COMMAND('command'), COMMAND('cmd')], []),
];

export interface ConnectorIdentity {
  readonly connectorId: string;
  readonly accountId: string;
  readonly oauthScopes?: readonly string[];
  /** Attestation produced by the sign-in verifier. Config flags alone are not enough. */
  readonly attestation: string;
}

export interface ConnectionVerifier {
  readonly verify: (connection: ConnectorIdentity) => boolean;
}

export interface McpServerPin {
  readonly serverId: string;
  readonly toolName: string;
  readonly schemaHash: string;
  readonly attestation: string;
}

let catalogIndex: Map<string, ConnectorCatalogEntry[]> | undefined;

function catalogEntriesByNormalizedName(): Map<string, ConnectorCatalogEntry[]> {
  if (catalogIndex !== undefined) {
    return catalogIndex;
  }
  const index = new Map<string, ConnectorCatalogEntry[]>();
  for (const entry of CONNECTOR_CATALOG) {
    const key = normalizeToolName(`${entry.connectorId}.${entry.operation}`);
    const list = index.get(key);
    if (list === undefined) {
      index.set(key, [entry]);
    } else {
      list.push(entry);
    }
  }
  catalogIndex = index;
  return index;
}

/** Catalog row whose connector.operation name matches after normalization. */
export function catalogEntryForToolName(toolName: string): ConnectorCatalogEntry | undefined {
  const matches = catalogEntriesByNormalizedName().get(normalizeToolName(toolName)) ?? [];
  return matches.length === 1 ? matches[0] : undefined;
}

/** Resolve a catalog schema from verified connector identity and operation. */
export function resolveCatalogSchema(input: {
  readonly toolName: string;
  readonly connector?: ConnectorIdentity;
  readonly connectionVerifier?: ConnectionVerifier;
  readonly operation?: string;
  readonly mcpPin?: McpServerPin;
  readonly presentedSchemaHash?: string;
  readonly mcpVerifier?: (pin: McpServerPin) => boolean;
}): ToolPolicySchema | undefined {
  if (input.mcpPin !== undefined) {
    if (
      input.mcpVerifier?.(input.mcpPin) !== true ||
      input.presentedSchemaHash === undefined ||
      input.presentedSchemaHash !== input.mcpPin.schemaHash ||
      !toolNamesMatch(input.mcpPin.toolName, input.toolName)
    ) {
      return undefined;
    }
  }
  if (
    input.connector === undefined ||
    input.connectionVerifier === undefined ||
    input.connectionVerifier.verify(input.connector) !== true
  ) {
    return undefined;
  }
  const named = catalogEntryForToolName(input.toolName);
  const operation =
    input.operation ?? named?.operation ?? input.toolName.split('.').slice(1).join('.');
  const match = CONNECTOR_CATALOG.find(
    (entry) =>
      toolNamesMatch(entry.connectorId, input.connector?.connectorId ?? '') &&
      toolNamesMatch(entry.operation, operation),
  );
  if (match === undefined) {
    return undefined;
  }
  if (match.oauthScopes !== undefined && match.oauthScopes.length > 0) {
    const granted = new Set(input.connector.oauthScopes ?? []);
    if (!match.oauthScopes.every((scope) => granted.has(scope))) {
      return undefined;
    }
  }
  return match;
}

export interface GroupedConfirmation {
  readonly group: string;
  readonly tools: readonly string[];
}

/** Group unknown tools so an owner can confirm a connector in one step. */
export function groupUnknownTools(toolNames: readonly string[]): GroupedConfirmation[] {
  const groups = new Map<string, string[]>();
  for (const name of toolNames) {
    const group = name.includes('.') ? (name.split('.')[0] ?? 'unknown') : 'unknown';
    const list = groups.get(group) ?? [];
    list.push(name);
    groups.set(group, list);
  }
  return [...groups.entries()].map(([group, tools]) => ({ group, tools }));
}
