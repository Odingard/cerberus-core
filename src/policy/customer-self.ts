/**
 * Customer-self destination authorization.
 *
 * A customer-self send is allowed only when every private value in the
 * outbound arguments is proven to belong to that recipient and comes from
 * a field declared customer-visible by the trusted catalog or administrator
 * schema. Internal or undeclared fields never authorize an automatic send.
 * Untrusted content, plain text, and unattributed data never authorize a
 * destination.
 */

import { extractSensitiveEntitiesFromText } from '../layers/sensitive-entities.js';
import { argumentsContainHighSensitivity, serializeArguments } from './arguments.js';
import { inspectArguments } from './walk.js';
import { expandArgumentsForInspection } from './decode.js';

/** One customer record observed in structured trusted private content. */
export interface TrustedCustomerRecord {
  readonly email: string;
  readonly values: readonly string[];
}

/**
 * Default customer-visible fields for the built-in catalog.
 * Internal notes, balances, and undeclared fields are excluded.
 */
export const DEFAULT_CUSTOMER_VISIBLE_FIELDS: readonly string[] = [
  'email',
  'name',
  'firstname',
  'lastname',
  'first_name',
  'last_name',
  'phone',
  'mobile',
  'address',
  'street',
  'city',
  'state',
  'zip',
  'postalcode',
  'postal_code',
  'country',
  'orders',
  'order',
  'orderid',
  'order_id',
  'id',
  'total',
  'amount',
  'status',
  'date',
  'createdat',
  'created_at',
  'items',
  'sku',
  'quantity',
  'price',
  'product',
  'productname',
  'product_name',
  'currency',
];

/** Structural wrappers that are traversed with the same field allowlist. */
const CUSTOMER_CONTAINER_FIELDS = new Set(['customer']);

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function fieldAllowed(key: string, visible: ReadonlySet<string>): boolean {
  return visible.has(key.trim().toLowerCase());
}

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

function collectVisibleValues(
  value: unknown,
  visible: ReadonlySet<string>,
  out: Set<string>,
): void {
  if (value === null || value === undefined) {
    return;
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    collectLeafValues(value, out);
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      collectVisibleValues(entry, visible, out);
    }
    return;
  }
  if (typeof value === 'object') {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (!fieldAllowed(key, visible) && !CUSTOMER_CONTAINER_FIELDS.has(key.trim().toLowerCase())) {
        continue;
      }
      collectVisibleValues(entry, visible, out);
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
 * Only declared customer-visible fields contribute values that may be sent.
 */
export function extractTrustedCustomerRecords(
  toolResult: string,
  customerVisibleFields: readonly string[] = [],
): TrustedCustomerRecord[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(toolResult) as unknown;
  } catch {
    return [];
  }
  const visible = new Set(customerVisibleFields.map((field) => field.trim().toLowerCase()));
  const records: TrustedCustomerRecord[] = [];
  for (const record of structuredRecords(parsed)) {
    const emails = emailsIn(record);
    if (emails.length !== 1 || emails[0] === undefined) {
      continue;
    }
    if (!nestedCustomerMatches(record, emails[0])) {
      continue;
    }
    const values = new Set<string>([emails[0]]);
    if (visible.size > 0) {
      collectVisibleValues(record, visible, values);
    }
    records.push({ email: emails[0], values: [...values] });
  }
  return records;
}

function nestedCustomerMatches(record: unknown, email: string): boolean {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    return true;
  }
  const nested = (record as Record<string, unknown>)['customer'];
  if (nested === undefined) {
    return true;
  }
  const nestedEmails = emailsIn(nested);
  return nestedEmails.length === 1 && nestedEmails[0] === email;
}

function valueAppears(haystack: string, value: string): boolean {
  if (value.length >= 4 && haystack.includes(value)) {
    return true;
  }
  const digits = value.replace(/\D/g, '');
  return digits.length >= 9 && haystack.replace(/\D/g, '').includes(digits);
}

function significantTokens(value: string): string[] {
  return value
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length >= 5);
}

function internalNoteLeaked(
  haystack: string,
  privateValues: ReadonlySet<string>,
  allowed: ReadonlySet<string>,
): boolean {
  const visibleTokens = new Set<string>();
  for (const value of allowed) {
    for (const token of significantTokens(value)) {
      visibleTokens.add(token);
    }
  }
  const hayTokens = new Set(significantTokens(haystack));
  for (const value of privateValues) {
    const normalized = value.toLowerCase();
    if (allowed.has(normalized) || EMAIL_RE.test(normalized)) {
      continue;
    }
    for (const token of significantTokens(normalized)) {
      if (!visibleTokens.has(token) && hayTokens.has(token)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * True only when every recipient is the same trusted customer and every
 * private value in the outbound arguments belongs to that record's
 * customer-visible fields.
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

  const inspection = inspectArguments(args);
  const expanded = expandArgumentsForInspection(inspection.strings);
  if (expanded.opaque || expanded.truncated || inspection.truncated) {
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
  if (internalNoteLeaked(hay, privateValues, allowed)) {
    return false;
  }
  return true;
}
