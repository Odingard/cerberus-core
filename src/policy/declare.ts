/**
 * Build trusted argument schemas from a tool's own parameter definition.
 *
 * `protect` still fail-closes when a tool has no schema. This helper only
 * changes how the schema is declared: argument names come from Zod, JSON
 * Schema, or an explicit name list, and roles are inferred from those names.
 * Call arguments never become a schema.
 */

import type { IdentityConfig, ToolCapabilityClass } from './types.js';
import type { ArgumentRole, ToolArgumentSchema, ToolPolicySchema } from './schema.js';
import {
  confirmToolCapabilities,
  suggestToolCapabilities,
  type CapabilitySuggestion,
} from './classify.js';
import type { TrustOverride } from '../types/config.js';
import { MAX_ARG_DEPTH } from './walk.js';

/** One tool definition used to declare a trusted policy schema. */
export interface ToolDefinitionInput {
  readonly toolName: string;
  readonly capability?: ToolCapabilityClass;
  /**
   * Parameter contract: a Zod object, a JSON Schema object, a `{ properties }`
   * map, or an explicit list of argument names. Omitted means the tool takes
   * no arguments.
   */
  readonly parameters?: unknown;
  readonly confidentiality?: 'private' | 'public';
  readonly contentTrust?: 'trusted' | 'untrusted';
  /** Optional per-argument role overrides. Names must exist on the definition. */
  readonly argumentRoles?: Readonly<Record<string, ArgumentRole>>;
  readonly customerVisibleFields?: readonly string[];
}

export interface DeclareToolPolicyInput {
  readonly toolNames: readonly string[];
  readonly outboundTools?: readonly string[];
  readonly confirmed: Readonly<Record<string, ToolCapabilityClass>>;
  readonly definitions: readonly Omit<ToolDefinitionInput, 'capability'>[];
  readonly descriptions?: Readonly<Record<string, string>>;
}

export interface DeclaredToolPolicy {
  readonly suggestions: readonly CapabilitySuggestion[];
  readonly toolClasses: Readonly<Record<string, ToolCapabilityClass>>;
  readonly toolSchemas: readonly ToolPolicySchema[];
  readonly trustOverrides: readonly TrustOverride[];
}

const DESTINATION_NAMES = new Set([
  'to',
  'cc',
  'bcc',
  'recipient',
  'recipients',
  'dest',
  'destination',
  'channel',
  'email',
  'mailto',
  'webhook',
  'endpoint',
]);

const COMMAND_NAMES = new Set(['command', 'cmd', 'script', 'shell', 'code']);
const AMOUNT_NAMES = new Set(['amount', 'cost', 'price', 'total', 'spend', 'unitcost']);
const IDENTITY_NAMES = new Set([
  'asuser',
  'runas',
  'runasuser',
  'userid',
  'principal',
  'impersonate',
  'impersonateuser',
  'delegateduser',
  'actas',
  'onbehalfofuser',
]);
const PERMISSION_NAMES = new Set([
  'role',
  'roles',
  'permission',
  'permissions',
  'grant',
  'grants',
  'scope',
  'scopes',
  'isadmin',
]);
const RESOURCE_NAMES = new Set([
  'id',
  'path',
  'file',
  'filepath',
  'filename',
  'fileid',
  'query',
  'q',
  'repo',
  'bucket',
  'key',
  'table',
  'customerid',
  'resource',
  'url',
  'uri',
  'object',
  'channel',
]);
const CONTENT_NAMES = new Set([
  'body',
  'text',
  'subject',
  'message',
  'html',
  'content',
  'value',
  'payload',
  'data',
  'input',
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizeArgName(name: string): string {
  return name.replace(/[_\-.]/g, '').toLowerCase();
}

function uniqueNames(names: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const name of names) {
    if (name.length === 0 || seen.has(name)) {
      continue;
    }
    seen.add(name);
    out.push(name);
  }
  return out;
}

function joinPath(prefix: string, key: string): string {
  return prefix === '' ? key : `${prefix}.${key}`;
}

function decodePointerSegment(segment: string): string {
  return segment.replace(/~1/g, '/').replace(/~0/g, '~');
}

function resolveLocalRef(ref: string, root: Record<string, unknown>): unknown {
  if (!ref.startsWith('#/')) {
    return undefined;
  }
  let current: unknown = root;
  for (const raw of ref.slice(2).split('/')) {
    if (!isRecord(current)) {
      return undefined;
    }
    const key = decodePointerSegment(raw);
    if (!(key in current)) {
      return undefined;
    }
    current = current[key];
  }
  return current;
}

function isJsonSchemaShape(schema: Record<string, unknown>): boolean {
  return (
    isRecord(schema['properties']) ||
    schema['items'] !== undefined ||
    typeof schema['$ref'] === 'string' ||
    Array.isArray(schema['allOf']) ||
    Array.isArray(schema['anyOf']) ||
    Array.isArray(schema['oneOf']) ||
    isRecord(schema['$defs']) ||
    isRecord(schema['definitions'])
  );
}

function collectJsonSchemaPaths(
  schema: unknown,
  prefix: string,
  out: string[],
  depth: number,
  root: Record<string, unknown>,
  failed: { value: boolean },
): void {
  if (failed.value || depth > MAX_ARG_DEPTH) {
    return;
  }
  if (!isRecord(schema)) {
    failed.value = true;
    return;
  }
  if (typeof schema['$ref'] === 'string') {
    const resolved = resolveLocalRef(schema['$ref'], root);
    if (resolved === undefined) {
      failed.value = true;
      return;
    }
    collectJsonSchemaPaths(resolved, prefix, out, depth + 1, root, failed);
  }
  for (const key of ['allOf', 'anyOf', 'oneOf'] as const) {
    const branches = schema[key];
    if (!Array.isArray(branches)) {
      continue;
    }
    for (const branch of branches) {
      collectJsonSchemaPaths(branch, prefix, out, depth + 1, root, failed);
    }
  }
  if (isRecord(schema['properties'])) {
    for (const [key, child] of Object.entries(schema['properties'])) {
      const path = joinPath(prefix, key);
      out.push(path);
      collectJsonSchemaPaths(child, path, out, depth + 1, root, failed);
    }
  }
  if (schema['items'] !== undefined) {
    collectJsonSchemaPaths(schema['items'], prefix, out, depth + 1, root, failed);
  }
}

function zodElement(schema: Record<string, unknown>): unknown {
  if (schema['element'] !== undefined) {
    return schema['element'];
  }
  const def = schema['def'];
  if (isRecord(def) && def['element'] !== undefined) {
    return def['element'];
  }
  return undefined;
}

function unwrapZod(schema: Record<string, unknown>): Record<string, unknown> {
  const unwrap = schema['unwrap'];
  if (typeof unwrap === 'function') {
    try {
      const inner: unknown = Reflect.apply(unwrap, schema, []);
      if (isRecord(inner)) {
        return inner;
      }
    } catch {
      return schema;
    }
  }
  const def = schema['def'];
  if (isRecord(def) && isRecord(def['innerType'])) {
    return def['innerType'];
  }
  return schema;
}

function collectZodPaths(schema: unknown, prefix: string, out: string[], depth: number): boolean {
  if (!isRecord(schema) || depth > MAX_ARG_DEPTH) {
    return false;
  }
  const current = unwrapZod(schema);
  if (isRecord(current['shape'])) {
    for (const [key, child] of Object.entries(current['shape'])) {
      const path = joinPath(prefix, key);
      out.push(path);
      collectZodPaths(child, path, out, depth + 1);
    }
    return true;
  }
  const element = zodElement(current);
  if (element !== undefined) {
    collectZodPaths(element, prefix, out, depth + 1);
    return prefix !== '' || out.length > 0;
  }
  return false;
}

/**
 * Read argument names from a Zod object, JSON Schema, `{ properties }` map,
 * or an explicit string list. Nested object fields are returned as dotted
 * paths so a valid nested call is not treated as undeclared. Unknown shapes
 * yield no names.
 */
export function argumentNamesFromParameters(parameters: unknown): string[] {
  if (parameters === undefined || parameters === null) {
    return [];
  }
  if (Array.isArray(parameters)) {
    return uniqueNames(parameters.filter((entry): entry is string => typeof entry === 'string'));
  }
  if (!isRecord(parameters)) {
    return [];
  }
  const collected: string[] = [];
  if (collectZodPaths(parameters, '', collected, 0)) {
    return uniqueNames(collected);
  }
  if (isJsonSchemaShape(parameters)) {
    const failed = { value: false };
    collectJsonSchemaPaths(parameters, '', collected, 0, parameters, failed);
    return failed.value ? [] : uniqueNames(collected);
  }
  const nested = parameters['jsonSchema'] ?? parameters['schema'];
  if (nested !== undefined && nested !== parameters) {
    return argumentNamesFromParameters(nested);
  }
  const toJson = parameters['toJSONSchema'];
  if (typeof toJson === 'function') {
    try {
      const json: unknown = Reflect.apply(toJson, parameters, []);
      return argumentNamesFromParameters(json);
    } catch {
      return [];
    }
  }
  return [];
}

function leafName(name: string): string {
  const parts = name.split('.');
  return parts[parts.length - 1] ?? name;
}

/** Infer a conservative argument role from the declared name and tool class. */
export function inferArgumentRole(name: string, capability: ToolCapabilityClass): ArgumentRole {
  const normalized = normalizeArgName(leafName(name));
  if (COMMAND_NAMES.has(normalized) || (capability === 'execute-code' && normalized === 'input')) {
    return 'command';
  }
  if (AMOUNT_NAMES.has(normalized)) {
    return 'amount';
  }
  if (IDENTITY_NAMES.has(normalized)) {
    return 'identity';
  }
  if (PERMISSION_NAMES.has(normalized)) {
    return 'permission';
  }
  if (
    capability === 'outbound' &&
    (DESTINATION_NAMES.has(normalized) || normalized === 'url' || normalized === 'uri')
  ) {
    return 'destination';
  }
  if (CONTENT_NAMES.has(normalized)) {
    return 'content';
  }
  if (RESOURCE_NAMES.has(normalized)) {
    return 'resource';
  }
  if (capability === 'outbound' || capability === 'write' || capability === 'memory') {
    return 'content';
  }
  if (capability === 'execute-code') {
    return 'command';
  }
  return 'resource';
}

function defaultConfidentiality(capability: ToolCapabilityClass): 'private' | 'public' | undefined {
  if (capability === 'read-private') {
    return 'private';
  }
  if (capability === 'read-untrusted') {
    return 'public';
  }
  return undefined;
}

function defaultContentTrust(capability: ToolCapabilityClass): 'trusted' | 'untrusted' | undefined {
  if (capability === 'read-untrusted') {
    return 'untrusted';
  }
  if (capability === 'read-private') {
    return 'trusted';
  }
  return undefined;
}

/** Build one trusted schema from a tool definition. */
export function schemaFromToolDefinition(definition: ToolDefinitionInput): ToolPolicySchema {
  const capability = definition.capability ?? 'unclassified';
  const names = argumentNamesFromParameters(definition.parameters);
  const args: ToolArgumentSchema[] = names.map((name) => ({
    name,
    role: definition.argumentRoles?.[name] ?? inferArgumentRole(name, capability),
  }));
  const confidentiality = definition.confidentiality ?? defaultConfidentiality(capability);
  const contentTrust = definition.contentTrust ?? defaultContentTrust(capability);
  return {
    toolName: definition.toolName,
    capability,
    arguments: args,
    ...(confidentiality !== undefined ? { confidentiality } : {}),
    ...(contentTrust !== undefined ? { contentTrust } : {}),
    ...(definition.customerVisibleFields !== undefined
      ? { customerVisibleFields: definition.customerVisibleFields }
      : {}),
  };
}

/** Build trusted schemas from framework or host tool definitions. */
export function schemasFromToolDefinitions(
  definitions: readonly ToolDefinitionInput[],
): ToolPolicySchema[] {
  return definitions.map((definition) => schemaFromToolDefinition(definition));
}

function trustFromCapability(
  toolName: string,
  capability: ToolCapabilityClass,
  schema: ToolPolicySchema,
): TrustOverride | undefined {
  if (capability === 'read-private' || capability === 'read-untrusted') {
    return {
      toolName,
      trustLevel: capability === 'read-private' ? 'trusted' : 'untrusted',
      ...(schema.confidentiality !== undefined ? { confidentiality: schema.confidentiality } : {}),
      ...(schema.contentTrust !== undefined ? { contentTrust: schema.contentTrust } : {}),
    };
  }
  return undefined;
}

/**
 * Confirm suggested classes and build schemas from the same tool definitions.
 * Unconfirmed tools stay unclassified and are omitted from `toolClasses`.
 */
export function declareToolPolicy(input: DeclareToolPolicyInput): DeclaredToolPolicy {
  const suggestions = suggestToolCapabilities(
    input.toolNames,
    input.outboundTools ?? [],
    input.descriptions,
  );
  const toolClasses = confirmToolCapabilities(suggestions, input.confirmed);
  const byName = new Map(input.definitions.map((definition) => [definition.toolName, definition]));
  const toolSchemas: ToolPolicySchema[] = [];
  const trustOverrides: TrustOverride[] = [];
  for (const toolName of input.toolNames) {
    const capability = toolClasses[toolName];
    if (capability === undefined) {
      continue;
    }
    const definition = byName.get(toolName) ?? { toolName };
    const schema = schemaFromToolDefinition({ ...definition, capability });
    toolSchemas.push(schema);
    const trust = trustFromCapability(toolName, capability, schema);
    if (trust !== undefined) {
      trustOverrides.push(trust);
    }
  }
  return { suggestions, toolClasses, toolSchemas, trustOverrides };
}

/**
 * Host-attested identity for local onboarding. Production hosts should pass
 * a principal verified by the gateway or SDK.
 */
export function hostAttestedIdentity(id: string, roles: readonly string[] = []): IdentityConfig {
  return {
    principal: {
      id,
      kind: 'human',
      roles,
      verified: true,
      verification: 'host-attested',
    },
    verify: () => true,
  };
}

/** Resolve generated schemas from `policy.toolDefinitions`. */
export function schemasFromPolicyDefinitions(
  definitions: readonly ToolDefinitionInput[] | undefined,
): readonly ToolPolicySchema[] | undefined {
  if (definitions === undefined || definitions.length === 0) {
    return undefined;
  }
  return schemasFromToolDefinitions(definitions);
}
