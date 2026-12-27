/**
 * Customer-self destination authorization.
 *
 * A recipient is the customer's own address only when that address was read
 * from content-trusted private data in the same record as the outbound
 * payload. Untrusted content never authorizes a destination.
 */

import { extractSensitiveEntitiesFromText } from '../layers/sensitive-entities.js';
import { argumentsContainHighSensitivity, serializeArguments } from './arguments.js';

/** One customer record observed in trusted private content. */
export interface TrustedCustomerRecord {
  readonly email: string;
  readonly values: readonly string[];
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function collectRecordValues(value: unknown, out: Set<string>): void {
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
      collectRecordValues(entry, out);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectRecordValues(entry, out);
    }
  }
}

function recordsFromResult(toolResult: string): unknown[] {
  try {
    const parsed: unknown = JSON.parse(toolResult);
    if (Array.isArray(parsed)) {
      return parsed;
    }
    if (parsed !== null && typeof parsed === 'object') {
      const records = (parsed as { records?: unknown }).records;
      if (Array.isArray(records)) {
        return records;
      }
      return [parsed];
    }
  } catch {
    return [toolResult];
  }
  return [toolResult];
}

/** Extract customer records from a trusted private tool result. */
export function extractTrustedCustomerRecords(toolResult: string): TrustedCustomerRecord[] {
  const records: TrustedCustomerRecord[] = [];
  for (const record of recordsFromResult(toolResult)) {
    const values = new Set<string>();
    collectRecordValues(record, values);
    const emails = [...values].filter((value) => EMAIL_RE.test(value));
    for (const email of emails) {
      records.push({ email, values: [...values] });
    }
  }
  return records;
}

/**
 * True when every recipient is the same trusted customer address and the
 * outbound payload contains only that record's data.
 */
export function isCustomerSelfEmail(
  destinations: readonly string[],
  args: Record<string, unknown>,
  trustedRecords: readonly TrustedCustomerRecord[],
): boolean {
  if (destinations.length === 0 || argumentsContainHighSensitivity(args)) {
    return false;
  }
  const recipients = destinations.map((destination) => destination.trim().toLowerCase());
  if (recipients.some((destination) => !EMAIL_RE.test(destination))) {
    return false;
  }
  const hay = serializeArguments(args).toLowerCase();
  return trustedRecords.some((record) => {
    if (!recipients.every((destination) => destination === record.email)) {
      return false;
    }
    const allowed = new Set(record.values.map((value) => value.toLowerCase()));
    allowed.add(record.email);
    for (const other of trustedRecords) {
      for (const value of other.values) {
        if (value.length >= 4 && hay.includes(value) && !allowed.has(value)) {
          return false;
        }
      }
    }
    return true;
  });
}
