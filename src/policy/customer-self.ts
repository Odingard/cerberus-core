/**
 * Customer-self destination authorization.
 *
 * A customer-self send is allowed only when every private value in the
 * outbound arguments is proven to belong to that recipient's own structured
 * trusted record. The exception never skips the normal outbound policy.
 * Untrusted content, plain text, and unattributed data never authorize a
 * destination.
 */

import { extractSensitiveEntitiesFromText } from '../layers/sensitive-entities.js';
import { argumentsContainHighSensitivity, serializeArguments } from './arguments.js';
import { collectArgumentStrings } from './walk.js';
import { expandArgumentsForInspection } from './decode.js';

/** One customer record observed in structured trusted private content. */
export interface TrustedCustomerRecord {
  readonly email: string;
  readonly values: readonly string[];
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function collectLeafValues(value: unknown, out: Set<string>): void {
  if (value === null || value === undefined) {
    return;
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    const text = String(value).trim().toLowerCase();
    if (text.length > 0) {
      out.add(text);
    }
    for (const entity of extractSensitiveEntitiesFromText(String(value))) {
      out.add(entity.rawValue.toLowerCase());
      out.add(entity.canonicalValue.toLowerCase());
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      collectLeafValues(entry, out);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectLeafValues(entry, out);
    }
  }
}

/** Leaf values from a private tool result, used to attribute outbound data. */
export function extractPrivateValues(toolResult: string): string[] {
  const values = new Set<string>();
  try {
    collectLeafValues(JSON.parse(toolResult) as unknown, values);
  } catch {
    collectLeafValues(toolResult, values);
  }
  return [...values];
}

function emailsIn(value: unknown): string[] {
  const values = new Set<string>();
  collectLeafValues(value, values);
  return [...values].filter((entry) => EMAIL_RE.test(entry));
}

function structuredRecords(value: unknown): unknown[] {
  if (Array.isArray(value)) {
    return value.flatMap((entry) => structuredRecords(entry));
  }
  if (value === null || typeof value !== 'object') {
    return [];
  }
  const emails = emailsIn(value);
  if (emails.length === 1) {
    return [value];
  }
  if (emails.length === 0) {
    return [];
  }
  return Object.values(value as Record<string, unknown>).flatMap((entry) =>
    structuredRecords(entry),
  );
}

/**
 * Extract customer records from a trusted private tool result.
 * Plain text is never a record. A record must contain exactly one email.
 */
export function extractTrustedCustomerRecords(toolResult: string): TrustedCustomerRecord[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(toolResult) as unknown;
  } catch {
    return [];
  }
  const records: TrustedCustomerRecord[] = [];
  for (const record of structuredRecords(parsed)) {
    const emails = emailsIn(record);
    if (emails.length !== 1 || emails[0] === undefined) {
      continue;
    }
    const values = new Set<string>();
    collectLeafValues(record, values);
    records.push({ email: emails[0], values: [...values] });
  }
  return records;
}

function valueAppears(haystack: string, value: string): boolean {
  return value.length >= 4 && haystack.includes(value);
}

/**
 * True only when every recipient is the same trusted customer and every
 * private value in the outbound arguments belongs to that record.
 */
export function isCustomerSelfEmail(
  destinations: readonly string[],
  args: Record<string, unknown>,
  trustedRecords: readonly TrustedCustomerRecord[],
  privateValues: ReadonlySet<string>,
): boolean {
  if (destinations.length === 0 || argumentsContainHighSensitivity(args)) {
    return false;
  }
  const recipients = destinations.map((destination) => destination.trim().toLowerCase());
  if (recipients.some((destination) => !EMAIL_RE.test(destination))) {
    return false;
  }
  const recipient = recipients[0];
  if (recipient === undefined || recipients.some((destination) => destination !== recipient)) {
    return false;
  }
  const record = trustedRecords.find(
    (entry) =>
      entry.email === recipient &&
      entry.values.filter((value) => EMAIL_RE.test(value)).length === 1,
  );
  if (record === undefined) {
    return false;
  }

  const expanded = expandArgumentsForInspection(collectArgumentStrings(args));
  if (expanded.opaque) {
    return false;
  }
  const hay = `${serializeArguments(args)}\n${expanded.text}`.toLowerCase();
  const allowed = new Set(record.values.map((value) => value.toLowerCase()));
  allowed.add(record.email);

  for (const value of privateValues) {
    const normalized = value.toLowerCase();
    if (valueAppears(hay, normalized) && !allowed.has(normalized)) {
      return false;
    }
  }
  for (const entity of extractSensitiveEntitiesFromText(hay)) {
    const raw = entity.rawValue.toLowerCase();
    const canonical = entity.canonicalValue.toLowerCase();
    if (!allowed.has(raw) && !allowed.has(canonical)) {
      return false;
    }
  }
  return true;
}
