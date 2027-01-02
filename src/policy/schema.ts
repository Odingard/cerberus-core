/**
 * Schema-based tool policy. Each tool declares the meaning of every
 * argument. Sensitive tools fail closed when an argument is undeclared
 * or bound to more than one role.
 */

import type { ToolCapabilityClass } from './types.js';
import { walkArguments } from './walk.js';

/** Semantic role of a tool argument. */
export type ArgumentRole =
  | 'command'
  | 'destination'
  | 'resource'
  | 'identity'
  | 'permission'
  | 'content'
  | 'amount'
  | 'opaque';

/** One declared argument on a tool. */
export interface ToolArgumentSchema {
  readonly name: string;
  readonly role: ArgumentRole;
  readonly required?: boolean;
}

/** Trusted policy schema for one tool. */
export interface ToolPolicySchema {
  readonly toolName: string;
  readonly capability: ToolCapabilityClass;
  readonly arguments: readonly ToolArgumentSchema[];
  readonly connectorId?: string;
  readonly operation?: string;
  readonly mcpServerId?: string;
  readonly schemaHash?: string;
  readonly oauthScopes?: readonly string[];
  /** Whether results may contain private data. */
  readonly confidentiality?: 'private' | 'public';
  /** Whether result content is trusted. External sources are untrusted. */
  readonly contentTrust?: 'trusted' | 'untrusted';
  /** Trusted fixed cost charged for each successful authorization of this tool. */
  readonly unitCost?: number;
  /** When true, the tool is a paid call and must declare a trusted cost or amount. */
  readonly paid?: boolean;
  /** Currency for `unitCost` and declared amounts. Default: the limit currency. */
  readonly currency?: string;
  /**
   * Fields from this tool's result that may be sent automatically to the
   * customer they belong to. Undeclared and internal fields are excluded.
   */
  readonly customerVisibleFields?: readonly string[];
}

const SENSITIVE: ReadonlySet<ToolCapabilityClass> = new Set([
  'outbound',
  'execute-code',
  'identity',
  'financial',
  'write',
  'unclassified',
]);

/** True when undeclared arguments on this class must fail closed. */
export function isSensitiveCapability(capability: ToolCapabilityClass): boolean {
  return SENSITIVE.has(capability);
}

/** Look up a declared schema by tool name. */
export function findToolSchema(
  toolName: string,
  schemas: readonly ToolPolicySchema[] | undefined,
): ToolPolicySchema | undefined {
  return schemas?.find((entry) => entry.toolName === toolName);
}

export interface SchemaBinding {
  readonly schema: ToolPolicySchema | undefined;
  readonly undeclared: readonly string[];
  readonly ambiguous: readonly string[];
}

function pathWithoutIndexes(path: string): string {
  return path.replace(/\[\d+\]/g, '');
}

function rolesForEntry(
  roles: ReadonlyMap<string, ArgumentRole[]>,
  key: string,
  path: string,
): ArgumentRole[] | undefined {
  return roles.get(path) ?? roles.get(pathWithoutIndexes(path)) ?? roles.get(key);
}

function roleMap(schema: ToolPolicySchema): Map<string, ArgumentRole[]> {
  const roles = new Map<string, ArgumentRole[]>();
  for (const argument of schema.arguments) {
    const existing = roles.get(argument.name) ?? [];
    existing.push(argument.role);
    roles.set(argument.name, existing);
  }
  return roles;
}

/** Resolve the declared role for one walked argument, preferring exact paths. */
export function resolvedArgumentRole(
  schema: ToolPolicySchema,
  key: string,
  path: string,
): ArgumentRole | undefined {
  const found = rolesForEntry(roleMap(schema), key, path);
  if (found === undefined || new Set(found).size !== 1) {
    return undefined;
  }
  return found[0];
}

/** Bind call arguments to a schema and report undeclared or ambiguous keys. */
export function bindArgumentsToSchema(
  toolName: string,
  args: Record<string, unknown>,
  schemas: readonly ToolPolicySchema[] | undefined,
): SchemaBinding {
  const schema = findToolSchema(toolName, schemas);
  if (schema === undefined) {
    return { schema: undefined, undeclared: Object.keys(args ?? {}), ambiguous: [] };
  }
  const roles = roleMap(schema);
  const undeclared: string[] = [];
  const ambiguous: string[] = [];
  const seen = new Set<string>();
  for (const entry of walkArguments(args)) {
    if (seen.has(entry.path)) {
      continue;
    }
    seen.add(entry.path);
    const found = rolesForEntry(roles, entry.key, entry.path);
    if (found === undefined) {
      undeclared.push(entry.path);
    } else if (new Set(found).size > 1) {
      ambiguous.push(entry.path);
    }
  }
  return { schema, undeclared, ambiguous };
}

function collectRoleValues(
  args: Record<string, unknown>,
  schema: ToolPolicySchema,
  role: ArgumentRole,
): unknown[] {
  const values: unknown[] = [];
  for (const entry of walkArguments(args)) {
    if (resolvedArgumentRole(schema, entry.key, entry.path) === role) {
      values.push(entry.value);
    }
  }
  return values;
}

function flattenStrings(value: unknown, out: string[]): void {
  if (typeof value === 'string' && value.length > 0) {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      flattenStrings(entry, out);
    }
  }
}

/** All command strings declared on the schema. */
export function commandsFromSchema(
  args: Record<string, unknown>,
  schema: ToolPolicySchema,
): string[] {
  const out: string[] = [];
  for (const value of collectRoleValues(args, schema, 'command')) {
    flattenStrings(value, out);
  }
  return out;
}

/** All destination strings declared on the schema, including arrays. */
export function destinationsFromSchema(
  args: Record<string, unknown>,
  schema: ToolPolicySchema,
): string[] {
  const out: string[] = [];
  for (const value of collectRoleValues(args, schema, 'destination')) {
    flattenStrings(value, out);
  }
  return out;
}

/** All resource strings declared on the schema. */
export function resourcesFromSchema(
  args: Record<string, unknown>,
  schema: ToolPolicySchema,
): string[] {
  const out: string[] = [];
  for (const value of collectRoleValues(args, schema, 'resource')) {
    flattenStrings(value, out);
  }
  return out;
}

/** Identity/delegation values declared on the schema. */
export function identitiesFromSchema(
  args: Record<string, unknown>,
  schema: ToolPolicySchema,
): string[] {
  const out: string[] = [];
  for (const value of collectRoleValues(args, schema, 'identity')) {
    flattenStrings(value, out);
  }
  return out;
}

/** Permission-grant values declared on the schema. */
export function permissionsFromSchema(
  args: Record<string, unknown>,
  schema: ToolPolicySchema,
): unknown[] {
  return collectRoleValues(args, schema, 'permission');
}
