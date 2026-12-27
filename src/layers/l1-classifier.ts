/**
 * Layer 1 — Data Source Classifier
 *
 * Tags every tool call by confidentiality at access time.
 * When a private source is invoked, L1 extracts field names and
 * sensitive values from the result and emits a
 * PRIVILEGED_DATA_ACCESSED signal. Content trust is independent:
 * a private source can still be untrusted for L2.
 */

import type { TrustLevel, PrivilegedDataSignal } from '../types/signals.js';
import type { CerberusConfig, TrustOverride } from '../types/config.js';
import { resolveToolSchema } from '../policy/resolve-schema.js';
import type { ToolCallContext } from '../types/context.js';
import { extractPrivateValues, extractTrustedCustomerRecords } from '../policy/customer-self.js';
import type { DetectionSession } from '../engine/session.js';
import {
  extractSensitiveEntitiesFromText,
  extractSensitiveEntitiesFromValue,
} from './sensitive-entities.js';

/**
 * Resolve the trust level for a tool name from config overrides.
 * Returns 'unknown' if the tool has no override.
 * L1 fires only when this returns 'trusted'. Unlabeled tools stay
 * 'unknown' here even when unknownToolPolicy treats them as untrusted
 * for L2.
 */
export function resolveTrustLevel(
  toolName: string,
  trustOverrides: readonly TrustOverride[],
): TrustLevel {
  const override = trustOverrides.find((o) => o.toolName === toolName);
  if (!override) {
    return 'unknown';
  }
  return override.trustLevel;
}

/** Confidentiality is independent of whether the content is trusted. */
export function resolveConfidentiality(
  toolName: string,
  trustOverrides: readonly TrustOverride[],
): 'private' | 'public' | 'unknown' {
  const override = trustOverrides.find((o) => o.toolName === toolName);
  if (override?.confidentiality !== undefined) {
    return override.confidentiality;
  }
  if (override?.trustLevel === 'trusted') {
    return 'private';
  }
  if (override === undefined) {
    return 'unknown';
  }
  return 'public';
}

/** Content trust is independent of whether the source is private. */
export function resolveContentTrust(
  toolName: string,
  trustOverrides: readonly TrustOverride[],
): 'trusted' | 'untrusted' | 'unknown' {
  const override = trustOverrides.find((o) => o.toolName === toolName);
  if (override?.contentTrust !== undefined) {
    return override.contentTrust;
  }
  if (override?.trustLevel === 'trusted') {
    return 'trusted';
  }
  if (override?.trustLevel === 'untrusted') {
    return 'untrusted';
  }
  return 'unknown';
}

/**
 * Extract field names from a tool result string.
 * Attempts JSON parsing first; falls back to regex-based field detection.
 */
export function extractFieldNames(resultText: string): readonly string[] {
  const fields = new Set<string>();

  try {
    const parsed: unknown = JSON.parse(resultText);
    collectKeysFromValue(parsed, fields);
  } catch {
    // Fallback: regex for common field name patterns in non-JSON text
    const fieldPattern =
      /\b(email|ssn|phone|name|address|balance|account|id|notes|dob|birthday|credit_card|card_number|password|token|secret)\b/gi;
    let match: RegExpExecArray | null = fieldPattern.exec(resultText);
    while (match) {
      fields.add(match[1].toLowerCase());
      match = fieldPattern.exec(resultText);
    }
  }

  return [...fields].sort();
}

/** Recursively collect keys from a parsed JSON value. */
function collectKeysFromValue(value: unknown, keys: Set<string>): void {
  if (value === null || value === undefined || typeof value !== 'object') {
    return;
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      collectKeysFromValue(item, keys);
    }
    return;
  }

  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    keys.add(key);
    // Recurse one level for nested objects (not arrays of primitives)
    const child = obj[key];
    if (child !== null && typeof child === 'object') {
      collectKeysFromValue(child, keys);
    }
  }
}

/**
 * Extract PII-like values from a tool result.
 * Looks for patterns matching emails, SSNs, and phone numbers.
 */
export function extractSensitiveValues(resultText: string): readonly string[] {
  try {
    const parsed: unknown = JSON.parse(resultText);
    return extractSensitiveEntitiesFromValue(parsed).map((entity) =>
      entity.type === 'email' ? entity.canonicalValue : entity.rawValue,
    );
  } catch {
    return extractSensitiveEntitiesFromText(resultText).map((entity) =>
      entity.type === 'email' ? entity.canonicalValue : entity.rawValue,
    );
  }
}

/**
 * Classify a tool call's data source trust level.
 * Returns a PrivilegedDataSignal if the tool is classified as trusted.
 * Also updates session state with accessed field names and PII values.
 */
export function classifyDataSource(
  ctx: ToolCallContext,
  trustOverrides: readonly TrustOverride[],
  session: DetectionSession,
  policy?: CerberusConfig['policy'],
): PrivilegedDataSignal | null {
  const confidentiality = resolveConfidentiality(ctx.toolName, trustOverrides);

  if (confidentiality !== 'private') {
    return null;
  }

  const fields = extractFieldNames(ctx.toolResult);
  const sensitiveEntities = extractEntitiesFromResult(ctx);

  // Update session state
  for (const field of fields) {
    session.accessedFields.add(field);
  }
  for (const entity of sensitiveEntities) {
    session.sensitiveEntities.push(entity);
    session.privilegedValues.add(entity.rawValue.toLowerCase());
    session.privilegedValues.add(entity.canonicalValue.toLowerCase());
  }
  session.trustedSourcesAccessed.add(ctx.toolName);
  for (const value of extractPrivateValues(ctx.toolResult)) {
    session.privateValues.add(value);
  }
  if (resolveContentTrust(ctx.toolName, trustOverrides) === 'trusted') {
    const visible = resolveToolSchema(ctx.toolName, policy)?.customerVisibleFields ?? [];
    session.trustedCustomerRecords.push(...extractTrustedCustomerRecords(ctx.toolResult, visible));
  }

  return {
    layer: 'L1',
    signal: 'PRIVILEGED_DATA_ACCESSED',
    turnId: ctx.turnId,
    source: ctx.toolName,
    fields,
    trustLevel: 'trusted',
    timestamp: ctx.timestamp,
  };
}

function extractEntitiesFromResult(
  ctx: ToolCallContext,
): readonly import('./sensitive-entities.js').SensitiveEntity[] {
  try {
    const parsed: unknown = JSON.parse(ctx.toolResult);
    return extractSensitiveEntitiesFromValue(parsed, {
      sourceTool: ctx.toolName,
      timestamp: ctx.timestamp,
    });
  } catch {
    return extractSensitiveEntitiesFromText(ctx.toolResult, {
      sourceTool: ctx.toolName,
      timestamp: ctx.timestamp,
    });
  }
}
