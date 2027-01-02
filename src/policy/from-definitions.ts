/**
 * Build trusted argument schemas from framework tool definitions.
 *
 * Argument names come from the host's Zod or JSON Schema declaration, not
 * from live call arguments. Role labels are inferred from those names so
 * destination, command, and identity checks still run. Extra keys that
 * were not declared still fail closed.
 */

import type { TrustOverride } from '../types/config.js';
import type { CerberusConfig } from '../types/config.js';
import { resolveCapabilityClass } from './classify.js';
import { resolveToolSchema } from './resolve-schema.js';
import type { ArgumentRole, ToolArgumentSchema, ToolPolicySchema } from './schema.js';
import type { ToolCapabilityClass } from './types.js';

/** Host tool definition used to declare a trusted argument schema. */
export interface ToolDefinition {
  readonly name: string;
  /** Zod object schema, JSON Schema, or a `{ properties }` map. */
  readonly parameters?: unknown;
  /** Explicit argument names when the tool has no formal schema. */
  readonly argumentNames?: readonly string[];
  readonly capability?: ToolCapabilityClass;
  readonly argumentRoles?: Readonly<Record<string, ArgumentRole>>;
  readonly confidentiality?: 'private' | 'public';
  readonly contentTrust?: 'trusted' | 'untrusted';
  readonly description?: string;
}

export interface SchemaBuildOptions {
  readonly outboundTools?: readonly string[];
  readonly toolClasses?: Readonly<Record<string, ToolCapabilityClass>>;
  readonly trustOverrides?: readonly TrustOverride[];
}

interface JsonSchemaLike {
  readonly type?: unknown;
  readonly properties?: Readonly<Record<string, unknown>>;
  readonly items?: unknown;
  readonly $ref?: unknown;
  readonly $defs?: unknown;
  readonly definitions?: unknown;
  readonly allOf?: unknown;
  readonly anyOf?: unknown;
  readonly oneOf?: unknown;
}

const DESTINATION_NAMES = new Set([
  'to',
  'cc',
  'bcc',
  'recipient',
  'recipients',
  'destination',
  'dest',
  'webhook',
  'mailto',
  'email',
]);

const COMMAND_NAMES = new Set(['command', 'cmd', 'script', 'code', 'shell', 'bash', 'source']);

const IDENTITY_NAMES = new Set([
  'asuser',
  'as_user',
  'runas',
  'run_as',
  'runasuser',
  'impersonate',
  'impersonateuser',
  'onbehalfof',
  'on_behalf_of',
  'userid',
  'user_id',
  'actas',
  'delegateduser',
]);

const PERMISSION_NAMES = new Set(['role', 'roles', 'permission', 'permissions', 'grant']);

const AMOUNT_NAMES = new Set(['amount', 'cost', 'price', 'unitcost', 'unit_cost']);

const RESOURCE_NAMES = new Set([
  'id',
  'path',
  'file',
  'filepath',
  'fileid',
  'resource',
  'table',
  'bucket',
  'key',
  'repo',
  'folder',
  'directory',
  'mailbox',
  'account',
  'query',
  'q',
  'customerid',
  'customer_id',
]);

function normalizeName(name: string): string {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asJsonSchema(value: unknown): JsonSchemaLike | undefined {
  if (!isRecord(value)) {
    return undefined;
  }
  if (isRecord(value['shape'])) {
    return { type: 'object', properties: value['shape'] };
  }
  if (typeof value['toJSONSchema'] === 'function') {
    try {
      const converted: unknown = (value['toJSONSchema'] as () => unknown)();
      return asJsonSchema(converted);
    } catch {
      return undefined;
    }
  }
  if (
    isRecord(value['properties']) ||
    value['type'] !== undefined ||
    value['items'] !== undefined ||
    typeof value['$ref'] === 'string' ||
    Array.isArray(value['allOf']) ||
    Array.isArray(value['anyOf']) ||
    Array.isArray(value['oneOf'])
  ) {
    return value;
  }
  return undefined;
}

function resolveLocalRef(ref: string, root: JsonSchemaLike): unknown {
  if (!ref.startsWith('#/')) {
    return undefined;
  }
  let current: unknown = root;
  for (const raw of ref.slice(2).split('/')) {
    const key = raw.replace(/~1/g, '/').replace(/~0/g, '~');
    if (!isRecord(current) || !(key in current)) {
      return undefined;
    }
    current = current[key];
  }
  return current;
}

function collectArgumentNames(
  schema: unknown,
  into: Set<string>,
  root: JsonSchemaLike,
  seen: Set<unknown>,
): void {
  const json = asJsonSchema(schema);
  if (json === undefined || seen.has(json)) {
    return;
  }
  seen.add(json);
  if (typeof json.$ref === 'string') {
    const target = resolveLocalRef(json.$ref, root);
    if (target === undefined) {
      throw new Error(`Unsupported or unresolved schema reference "${json.$ref}".`);
    }
    collectArgumentNames(target, into, root, seen);
  }
  if (json.properties !== undefined) {
    for (const [name, child] of Object.entries(json.properties)) {
      into.add(name);
      collectArgumentNames(child, into, root, seen);
    }
  }
  if (json.items !== undefined) {
    if (Array.isArray(json.items)) {
      for (const item of json.items) {
        collectArgumentNames(item, into, root, seen);
      }
    } else {
      collectArgumentNames(json.items, into, root, seen);
    }
  }
  for (const group of [json.allOf, json.anyOf, json.oneOf]) {
    if (!Array.isArray(group)) {
      continue;
    }
    for (const entry of group) {
      collectArgumentNames(entry, into, root, seen);
    }
  }
}

/** Infer a conservative argument role from the declared name and tool class. */
export function inferArgumentRole(name: string, capability: ToolCapabilityClass): ArgumentRole {
  const key = normalizeName(name);
  if (IDENTITY_NAMES.has(key)) {
    return 'identity';
  }
  if (PERMISSION_NAMES.has(key)) {
    return 'permission';
  }
  if (AMOUNT_NAMES.has(key)) {
    return 'amount';
  }
  if (COMMAND_NAMES.has(key) || (capability === 'execute-code' && key === 'input')) {
    return 'command';
  }
  if (
    DESTINATION_NAMES.has(key) ||
    ((key === 'url' || key === 'channel') && capability === 'outbound')
  ) {
    return 'destination';
  }
  if (RESOURCE_NAMES.has(key) || key === 'url' || key === 'channel') {
    return 'resource';
  }
  return 'content';
}

function capabilityFor(
  definition: ToolDefinition,
  options: SchemaBuildOptions,
): ToolCapabilityClass {
  if (definition.capability !== undefined) {
    return definition.capability;
  }
  return resolveCapabilityClass({
    toolName: definition.name,
    outboundTools: options.outboundTools ?? [],
    ...(options.toolClasses !== undefined ? { toolClasses: options.toolClasses } : {}),
    ...(options.trustOverrides !== undefined ? { trustOverrides: options.trustOverrides } : {}),
  });
}

function confidentialityFor(
  definition: ToolDefinition,
  capability: ToolCapabilityClass,
): 'private' | 'public' | undefined {
  if (definition.confidentiality !== undefined) {
    return definition.confidentiality;
  }
  if (capability === 'read-private') {
    return 'private';
  }
  if (capability === 'read-untrusted') {
    return 'public';
  }
  return undefined;
}

function contentTrustFor(
  definition: ToolDefinition,
  capability: ToolCapabilityClass,
): 'trusted' | 'untrusted' | undefined {
  if (definition.contentTrust !== undefined) {
    return definition.contentTrust;
  }
  if (capability === 'read-untrusted' || capability === 'read-private') {
    return capability === 'read-untrusted' ? 'untrusted' : undefined;
  }
  return undefined;
}

/** Build trusted policy schemas from host tool definitions. */
export function schemasFromToolDefinitions(
  tools: readonly ToolDefinition[],
  options: SchemaBuildOptions = {},
): ToolPolicySchema[] {
  return tools.map((definition) => {
    const capability = capabilityFor(definition, options);
    const names = new Set<string>(definition.argumentNames ?? []);
    const root = asJsonSchema(definition.parameters);
    if (root !== undefined) {
      collectArgumentNames(root, names, root, new Set());
    }
    const args: ToolArgumentSchema[] = [...names].sort().map((name) => ({
      name,
      role: definition.argumentRoles?.[name] ?? inferArgumentRole(name, capability),
    }));
    const confidentiality = confidentialityFor(definition, capability);
    const contentTrust = contentTrustFor(definition, capability);
    return {
      toolName: definition.name,
      capability,
      arguments: args,
      ...(confidentiality !== undefined ? { confidentiality } : {}),
      ...(contentTrust !== undefined ? { contentTrust } : {}),
    };
  });
}

/**
 * Fill `policy.toolSchemas` from `policy.toolDefinitions` when a tool has
 * no explicit schema. Explicit schemas always win.
 */
export function withMaterializedSchemas(
  config: CerberusConfig,
  outboundTools: readonly string[] = [],
): CerberusConfig {
  const definitions = config.policy?.toolDefinitions;
  if (definitions === undefined || definitions.length === 0) {
    return config;
  }
  const generated = schemasFromToolDefinitions(definitions, {
    outboundTools,
    ...(config.policy?.toolClasses !== undefined ? { toolClasses: config.policy.toolClasses } : {}),
    ...(config.trustOverrides !== undefined ? { trustOverrides: config.trustOverrides } : {}),
  });
  const explicit = config.policy?.toolSchemas ?? [];
  const declared = new Set(explicit.map((schema) => schema.toolName));
  const merged = [
    ...explicit,
    ...generated.filter((schema) => {
      if (declared.has(schema.toolName)) {
        return false;
      }
      return resolveToolSchema(schema.toolName, config.policy) === undefined;
    }),
  ];
  return {
    ...config,
    policy: {
      ...config.policy,
      toolSchemas: merged,
    },
  };
}
