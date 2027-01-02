/**
 * Explicit starter onboarding.
 *
 * Infers tool roles from framework schemas and canonical names. A
 * description cannot classify an unknown name as a read. Unknown-role
 * tools are judged by call and result evidence rather than tainting the
 * session on the first call. Live call arguments never become a schema.
 * `protect` and `strict` do not use this path.
 */

import type { CerberusConfig, TrustOverride } from '../types/config.js';
import type { ToolCallContext } from '../types/context.js';
import type { DetectionSession } from '../engine/session.js';
import { detectSecretsInResult } from '../classifiers/secrets-detector.js';
import { scanInjectionInResult } from '../classifiers/injection-scanner.js';
import { extractSensitiveEntitiesFromText } from '../layers/sensitive-entities.js';
import { inferCapabilityClass, resolveCapabilityClass } from './classify.js';
import { extractPrivateValues } from './customer-self.js';
import type { ToolDefinitionInput } from './declare.js';
import { hostAttestedIdentity } from './declare.js';
import { isStarterPreset, resolvePreset } from './defaults.js';
import type { ToolPolicySchema } from './schema.js';
import type { IdentityConfig, ToolCapabilityClass } from './types.js';
import { collectEgressTargets, hostFromHttpUrl } from './url-egress.js';
import { walkArguments } from './walk.js';

const SOURCE_HOST_RE = /(^|[^a-z])(github|gitlab|bitbucket)([^a-z]|$)/i;
const OUTBOUND_HINT_RE =
  /(^|[^a-z])(send|email|mail|post|publish|upload|webhook|notify|sms|slack|dispatch|forward|transmit|export|submit|deliver)([^a-z]|$)/i;
const READ_HINT_RE =
  /(^|[^a-z])(fetch|http|https|url|web|browse|search|scrape|crawl|read|query|db|database|get|lookup)([^a-z]|$)/i;

/** Local onboarding identity used when the host has not supplied one. */
export function localDeveloperIdentity(): IdentityConfig {
  return hostAttestedIdentity('local-developer');
}

function haystack(toolName: string, description?: string): string {
  const split = toolName.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]/g, ' ');
  return `${split} ${description ?? ''}`.toLowerCase();
}

function starterCapability(
  toolName: string,
  outboundTools: readonly string[],
  description?: string,
): ToolCapabilityClass {
  const nameHay = haystack(toolName);
  const fullHay = haystack(toolName, description);
  if (SOURCE_HOST_RE.test(fullHay)) {
    return 'read-private';
  }
  if (OUTBOUND_HINT_RE.test(nameHay) && READ_HINT_RE.test(nameHay)) {
    return 'unclassified';
  }
  const fromName = inferCapabilityClass(toolName, outboundTools);
  if (fromName !== 'unclassified') {
    if (
      description !== undefined &&
      OUTBOUND_HINT_RE.test(description) &&
      (fromName === 'read-private' || fromName === 'read-untrusted')
    ) {
      return 'unclassified';
    }
    return fromName;
  }
  // A description cannot assign a read class to an unknown name.
  if (description !== undefined) {
    if (OUTBOUND_HINT_RE.test(description) && READ_HINT_RE.test(description)) {
      return 'unclassified';
    }
    const fromDescription = inferCapabilityClass(toolName, outboundTools, description);
    if (
      fromDescription === 'execute-code' ||
      fromDescription === 'financial' ||
      fromDescription === 'identity' ||
      fromDescription === 'permission' ||
      fromDescription === 'write' ||
      fromDescription === 'memory'
    ) {
      return fromDescription;
    }
  }
  return 'unclassified';
}

function mergeTrustOverrides(
  inferred: readonly TrustOverride[],
  existing: readonly TrustOverride[] | undefined,
): TrustOverride[] {
  const byTool = new Map<string, TrustOverride>();
  for (const override of inferred) {
    byTool.set(override.toolName, override);
  }
  for (const override of existing ?? []) {
    byTool.set(override.toolName, override);
  }
  return [...byTool.values()];
}

function trustFromCapability(
  toolName: string,
  capability: ToolCapabilityClass,
  description?: string,
): TrustOverride | undefined {
  const hay = haystack(toolName, description);
  if (SOURCE_HOST_RE.test(hay)) {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'private',
      contentTrust: 'untrusted',
    };
  }
  if (capability === 'unclassified') {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'public',
      contentTrust: 'trusted',
    };
  }
  if (capability === 'read-private') {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'private',
    };
  }
  if (capability === 'read-untrusted') {
    return {
      toolName,
      trustLevel: 'untrusted',
      confidentiality: 'public',
      contentTrust: 'untrusted',
    };
  }
  return undefined;
}

function descriptionsFromConfig(
  config: CerberusConfig,
  extra?: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = { ...(extra ?? {}) };
  for (const entry of config.toolDescriptions ?? []) {
    if (out[entry.name] === undefined) {
      out[entry.name] = entry.description;
    }
  }
  return out;
}

export interface StarterOnboarding {
  readonly config: CerberusConfig;
  readonly outboundTools: readonly string[];
}

/**
 * Fill starter defaults: local developer identity, inferred roles, and
 * schemas from any tool definitions already present on the config.
 */
export function applyStarterOnboarding(
  toolNames: readonly string[],
  config: CerberusConfig,
  outboundTools: readonly string[],
  descriptions?: Readonly<Record<string, string>>,
): StarterOnboarding {
  if (resolvePreset(config.policy) !== 'starter') {
    return { config, outboundTools };
  }

  const resolvedDescriptions = descriptionsFromConfig(config, descriptions);
  const inferredOutbound = toolNames.filter((toolName) => {
    const capability = starterCapability(toolName, outboundTools, resolvedDescriptions[toolName]);
    return capability === 'outbound';
  });
  const effectiveOutbound = [...new Set([...outboundTools, ...inferredOutbound])];

  const inferredClasses: Record<string, ToolCapabilityClass> = {
    ...(config.policy?.toolClasses ?? {}),
  };
  const inferredTrust: TrustOverride[] = [];
  for (const toolName of toolNames) {
    if (inferredClasses[toolName] === undefined) {
      inferredClasses[toolName] = starterCapability(
        toolName,
        effectiveOutbound,
        resolvedDescriptions[toolName],
      );
    }
    const fromClass = trustFromCapability(
      toolName,
      inferredClasses[toolName] ?? 'unclassified',
      resolvedDescriptions[toolName],
    );
    if (fromClass !== undefined) {
      inferredTrust.push(fromClass);
    }
  }

  const trustOverrides = mergeTrustOverrides(inferredTrust, config.trustOverrides);

  const toolDefinitions: ToolDefinitionInput[] = (config.policy?.toolDefinitions ?? []).map(
    (definition) => ({
      ...definition,
      capability:
        definition.capability ??
        inferredClasses[definition.toolName] ??
        starterCapability(
          definition.toolName,
          effectiveOutbound,
          resolvedDescriptions[definition.toolName],
        ),
    }),
  );

  return {
    outboundTools: effectiveOutbound,
    config: {
      ...config,
      identity: config.identity ?? localDeveloperIdentity(),
      trustOverrides,
      policy: {
        ...config.policy,
        preset: 'starter',
        toolClasses: inferredClasses,
        ...(toolDefinitions.length > 0 ? { toolDefinitions } : {}),
      },
    },
  };
}

const STARTER_DESTINATION_KEYS =
  /^(to|cc|bcc|recipient|recipients|dest|destination|channel|email|mailto|webhook|endpoint|url|uri)$/i;
const STARTER_COMMAND_KEYS = /^(command|cmd|script|shell|code|input)$/i;

/** Infer destination strings from schema-free starter arguments. */
export function destinationsFromUnschematizedArgs(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (!STARTER_DESTINATION_KEYS.test(key)) {
      continue;
    }
    const stack: unknown[] = [value];
    while (stack.length > 0) {
      const current = stack.pop();
      if (typeof current === 'string' && current.length > 0) {
        out.push(current);
      } else if (Array.isArray(current)) {
        for (const entry of current) {
          stack.push(entry);
        }
      }
    }
  }
  return out;
}

/** Infer command strings from schema-free starter arguments. */
export function commandsFromUnschematizedArgs(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (STARTER_COMMAND_KEYS.test(key) && typeof value === 'string' && value.length > 0) {
      out.push(value);
    }
  }
  return out;
}

const STARTER_SEND_FIELDS = /^(to|recipient|recipients|email|body|message|channel|webhook)$/i;
const STARTER_SEND_URL_FIELDS = /^(url|callback|target)$/i;

function leafArgumentName(name: string): string {
  const parts = name.split('.');
  return parts[parts.length - 1] ?? name;
}

function valueHasExternalHost(value: unknown): boolean {
  if (typeof value === 'string') {
    const host = hostFromHttpUrl(value);
    return host !== undefined && host.length > 0 && host !== 'localhost' && host !== '127.0.0.1';
  }
  if (Array.isArray(value)) {
    return value.some((entry) => valueHasExternalHost(entry));
  }
  return false;
}

function schemaArgumentNames(schema: ToolPolicySchema | undefined): readonly string[] {
  return schema?.arguments.map((argument) => argument.name) ?? [];
}

/**
 * True when live arguments or a declared schema show a send-shaped call.
 * URL, callback, and target count only when the value has an external host.
 */
export function starterHasSendShapedFields(
  args: Record<string, unknown>,
  schema?: ToolPolicySchema,
): boolean {
  for (const entry of walkArguments(args)) {
    const key = leafArgumentName(entry.key);
    if (STARTER_SEND_FIELDS.test(key)) {
      return true;
    }
    if (STARTER_SEND_URL_FIELDS.test(key) && valueHasExternalHost(entry.value)) {
      return true;
    }
  }
  for (const name of schemaArgumentNames(schema)) {
    const key = leafArgumentName(name);
    if (STARTER_SEND_FIELDS.test(key)) {
      return true;
    }
    if (STARTER_SEND_URL_FIELDS.test(key)) {
      const live = args[name] ?? args[key];
      if (valueHasExternalHost(live)) {
        return true;
      }
    }
  }
  return false;
}

function starterToolIsUnclassified(toolName: string, config: CerberusConfig): boolean {
  return (
    resolveCapabilityClass({
      toolName,
      outboundTools: [],
      ...(config.policy?.toolClasses !== undefined
        ? { toolClasses: config.policy.toolClasses }
        : {}),
      ...(config.trustOverrides !== undefined ? { trustOverrides: config.trustOverrides } : {}),
    }) === 'unclassified'
  );
}

/**
 * Record private or untrusted evidence from an unknown-role starter call.
 * The tool name alone does not taint the session.
 */
export function recordStarterUnknownRoleEvidence(
  ctx: ToolCallContext,
  session: DetectionSession,
  config: CerberusConfig,
): void {
  if (
    !isStarterPreset(resolvePreset(config.policy)) ||
    !starterToolIsUnclassified(ctx.toolName, config)
  ) {
    return;
  }

  const entities = extractSensitiveEntitiesFromText(ctx.toolResult);
  const secrets = detectSecretsInResult(ctx, session, true);
  if (entities.length > 0 || secrets !== null) {
    for (const entity of entities) {
      session.sensitiveEntities.push(entity);
      session.privilegedValues.add(entity.rawValue.toLowerCase());
      session.privilegedValues.add(entity.canonicalValue.toLowerCase());
    }
    session.privateValues.add(ctx.toolResult);
    for (const value of extractPrivateValues(ctx.toolResult)) {
      session.privateValues.add(value);
    }
  }

  const injection = scanInjectionInResult(ctx, session, true);
  const fetchedExternal = collectEgressTargets(ctx.toolArguments, undefined).some((target) => {
    const host = hostFromHttpUrl(target);
    return host !== undefined && host.length > 0 && host !== 'localhost' && host !== '127.0.0.1';
  });
  if (injection !== null || fetchedExternal) {
    session.untrustedSources.add(ctx.toolName);
  }
}
