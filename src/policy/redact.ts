/**
 * Outbound DLP redaction.
 *
 * Detects SSN, Luhn-valid payment cards, email, phone, IBAN, secrets, and
 * values recorded from private reads, then masks those spans in tool
 * arguments. Audit records keep the entity type and path, never the raw value.
 */

import { detectSecrets } from '../classifiers/secrets-detector.js';
import type { DetectionSession } from '../engine/session.js';
import { DEFAULT_CUSTOMER_VISIBLE_FIELDS } from './customer-self.js';
import { destinationIsAuthorized, destinationIsConfirmedContact } from './destination.js';
import { resolveToolSchema } from './resolve-schema.js';
import { resolvedArgumentRole } from './schema.js';
import type {
  DestinationRedactionRule,
  RedactableEntityType,
  RedactionConfig,
  RedactionRecord,
} from './types.js';
import { walkArguments } from './walk.js';
import type { CerberusConfig } from '../types/config.js';

export const DEFAULT_REDACTABLE_ENTITIES: readonly RedactableEntityType[] = [
  'ssn',
  'card_number',
  'email',
  'phone',
  'iban',
  'secret',
  'session_private',
];

const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b|\b\d{3}\s\d{2}\s\d{4}\b|\b\d{9}\b/g;
const EMAIL_RE = /\b[\w.+-]+@[\w.-]+\.\w+\b/gi;
const PHONE_RE = /(?:\+?1[-.\s]+)?(?:\(\d{3}\)|\d{3})[-.\s]+\d{3}[-.\s]+\d{4}\b|\+\d{10,15}\b/g;
const CARD_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/gi;

export interface RedactionPlan {
  readonly arguments: Record<string, unknown>;
  readonly redactions: readonly RedactionRecord[];
}

export interface RedactionPlanInput {
  readonly toolName: string;
  readonly args: Record<string, unknown>;
  readonly destinations: readonly string[];
  readonly session: DetectionSession;
  readonly config: CerberusConfig;
}

interface Span {
  readonly start: number;
  readonly end: number;
  readonly type: RedactableEntityType;
}

/** Luhn checksum used to accept payment-card numbers and reject lookalikes. */
export function luhnValid(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = digits.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

function digitsOnly(value: string): string {
  return value.replace(/\D/g, '');
}

function enabledEntities(config: RedactionConfig | undefined): ReadonlySet<RedactableEntityType> {
  return new Set(config?.entities ?? DEFAULT_REDACTABLE_ENTITIES);
}

function maskFor(type: RedactableEntityType, token: string): string {
  return `[${token}:${type}]`;
}

function destinationMatches(destination: string, ruleDestination: string): boolean {
  return (
    destinationIsAuthorized(destination, [ruleDestination]) ||
    destination.trim().toLowerCase() === ruleDestination.trim().toLowerCase()
  );
}

function matchingRule(
  destinations: readonly string[],
  config: RedactionConfig | undefined,
): DestinationRedactionRule | undefined {
  if (config?.destinations === undefined || destinations.length === 0) {
    return undefined;
  }
  for (const destination of destinations) {
    for (const rule of config.destinations) {
      if (destinationMatches(destination, rule.destination)) {
        return rule;
      }
    }
  }
  return undefined;
}

function destinationAllowlisted(destinations: readonly string[], config: CerberusConfig): boolean {
  if (destinations.length === 0) {
    return false;
  }
  const extra = config.policy?.redaction?.allowlistedDestinations;
  return destinations.every(
    (destination) =>
      destinationIsAuthorized(destination, config.authorizedDestinations) ||
      destinationIsConfirmedContact(destination, config.confirmedContacts) ||
      destinationIsAuthorized(destination, extra),
  );
}

function typesForDestination(
  destinations: readonly string[],
  config: CerberusConfig,
): ReadonlySet<RedactableEntityType> | undefined {
  const redaction = config.policy?.redaction;
  if (redaction?.enabled !== true) {
    return undefined;
  }
  const enabled = enabledEntities(redaction);
  const rule = matchingRule(destinations, redaction);
  if (rule !== undefined) {
    const allowed = new Set(rule.allow ?? []);
    const requested = rule.entities ?? [...enabled];
    return new Set(requested.filter((type) => enabled.has(type) && !allowed.has(type)));
  }
  if (destinationAllowlisted(destinations, config)) {
    return new Set();
  }
  return enabled;
}

function customerVisibleFieldNames(toolName: string, config: CerberusConfig): ReadonlySet<string> {
  const declared = resolveToolSchema(toolName, config.policy)?.customerVisibleFields;
  const fields = declared ?? DEFAULT_CUSTOMER_VISIBLE_FIELDS;
  return new Set(fields.map((field) => field.trim().toLowerCase()));
}

function pathLeaf(path: string): string {
  const stripped = path.replace(/\[\d+\]/g, '');
  const parts = stripped.split('.');
  return (parts[parts.length - 1] ?? path).toLowerCase();
}

function isDestinationPath(
  toolName: string,
  path: string,
  key: string,
  config: CerberusConfig,
): boolean {
  const schema = resolveToolSchema(toolName, config.policy);
  if (schema === undefined) {
    return /^(to|cc|bcc|recipient|destination|channel)$/i.test(key);
  }
  return resolvedArgumentRole(schema, key, path) === 'destination';
}

function customerVisibleValue(
  value: string,
  session: DetectionSession,
  destinations: readonly string[],
): boolean {
  const recipients = destinations.map((entry) => entry.trim().toLowerCase());
  const lower = value.trim().toLowerCase();
  for (const record of session.trustedCustomerRecords) {
    if (!recipients.includes(record.email)) {
      continue;
    }
    if (record.values.some((entry) => entry.toLowerCase() === lower)) {
      return true;
    }
  }
  return false;
}

function collectRegexSpans(
  text: string,
  pattern: RegExp,
  type: RedactableEntityType,
  out: Span[],
): void {
  pattern.lastIndex = 0;
  let match = pattern.exec(text);
  while (match !== null) {
    const raw = match[0];
    if (type === 'card_number') {
      const digits = digitsOnly(raw);
      if (luhnValid(digits)) {
        out.push({ start: match.index, end: match.index + raw.length, type });
      }
    } else if (type === 'phone') {
      const digits = digitsOnly(raw);
      if (digits.length >= 10 && digits.length <= 15) {
        out.push({ start: match.index, end: match.index + raw.length, type });
      }
    } else if (type === 'ssn') {
      const digits = digitsOnly(raw);
      if (digits.length === 9 && !luhnValid(digits)) {
        out.push({ start: match.index, end: match.index + raw.length, type });
      }
    } else {
      out.push({ start: match.index, end: match.index + raw.length, type });
    }
    match = pattern.exec(text);
  }
}

function collectSecretSpans(text: string, out: Span[]): void {
  const secrets = detectSecrets(text);
  for (const values of secrets.values()) {
    for (const value of values) {
      let from = 0;
      const lowerText = text.toLowerCase();
      const lowerValue = value.toLowerCase();
      while (from < text.length) {
        const index = lowerText.indexOf(lowerValue, from);
        if (index < 0) {
          break;
        }
        out.push({ start: index, end: index + value.length, type: 'secret' });
        from = index + value.length;
      }
    }
  }
}

interface SessionValueSource {
  readonly privateValues: ReadonlySet<string>;
  readonly privilegedValues: ReadonlySet<string>;
  readonly detectedSecrets: ReadonlySet<string>;
}

function collectSessionSpans(text: string, session: SessionValueSource, out: Span[]): void {
  const lower = text.toLowerCase();
  const values = new Set<string>([
    ...session.privateValues,
    ...session.privilegedValues,
    ...session.detectedSecrets,
  ]);
  for (const value of values) {
    const needle = value.trim().toLowerCase();
    if (needle.length < 4) {
      continue;
    }
    let from = 0;
    while (from < lower.length) {
      const index = lower.indexOf(needle, from);
      if (index < 0) {
        break;
      }
      out.push({ start: index, end: index + needle.length, type: 'session_private' });
      from = index + needle.length;
    }
    const digits = needle.replace(/\D/g, '');
    if (digits.length >= 9) {
      const hayDigits = digitsOnly(text);
      if (hayDigits.includes(digits) && !lower.includes(needle)) {
        // Digit-normalized match: mask the original formatted span when present.
        const formatted = new RegExp(digits.split('').join('\\D*'), 'g');
        let match = formatted.exec(text);
        while (match !== null) {
          out.push({
            start: match.index,
            end: match.index + match[0].length,
            type: 'session_private',
          });
          match = formatted.exec(text);
        }
      }
    }
  }
}

function mergeSpans(spans: readonly Span[]): Span[] {
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: Span[] = [];
  for (const span of sorted) {
    const last = merged[merged.length - 1];
    if (last !== undefined && span.start < last.end) {
      continue;
    }
    merged.push(span);
  }
  return merged;
}

function spansForText(
  text: string,
  types: ReadonlySet<RedactableEntityType>,
  session: SessionValueSource,
): Span[] {
  const spans: Span[] = [];
  if (types.has('ssn')) {
    collectRegexSpans(text, SSN_RE, 'ssn', spans);
  }
  if (types.has('card_number')) {
    collectRegexSpans(text, CARD_RE, 'card_number', spans);
  }
  if (types.has('email')) {
    collectRegexSpans(text, EMAIL_RE, 'email', spans);
  }
  if (types.has('iban')) {
    collectRegexSpans(text, IBAN_RE, 'iban', spans);
  }
  if (types.has('phone')) {
    collectRegexSpans(text, PHONE_RE, 'phone', spans);
  }
  if (types.has('secret')) {
    collectSecretSpans(text, spans);
  }
  if (types.has('session_private')) {
    collectSessionSpans(text, session, spans);
  }
  return mergeSpans(spans);
}

function applySpans(text: string, spans: readonly Span[], token: string): string {
  if (spans.length === 0) {
    return text;
  }
  let out = '';
  let cursor = 0;
  for (const span of spans) {
    out += text.slice(cursor, span.start);
    out += maskFor(span.type, token);
    cursor = span.end;
  }
  out += text.slice(cursor);
  return out;
}

function cloneValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => cloneValue(entry));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      out[key] = cloneValue(entry);
    }
    return out;
  }
  return value;
}

function setAtPath(root: Record<string, unknown>, path: string, value: unknown): void {
  const parts: Array<string | number> = [];
  const pattern = /([^[.\]]+)|\[(\d+)\]/g;
  let match = pattern.exec(path);
  while (match !== null) {
    if (match[1] !== undefined) {
      parts.push(match[1]);
    } else if (match[2] !== undefined) {
      parts.push(Number(match[2]));
    }
    match = pattern.exec(path);
  }
  if (parts.length === 0) {
    return;
  }
  let current: unknown = root;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const part = parts[i];
    if (part === undefined || current === null || typeof current !== 'object') {
      return;
    }
    current = (current as Record<string | number, unknown>)[part];
  }
  const last = parts[parts.length - 1];
  if (last === undefined || current === null || typeof current !== 'object') {
    return;
  }
  (current as Record<string | number, unknown>)[last] = value;
}

/**
 * Plan argument masking for one outbound call. Returns the original arguments
 * when redaction is disabled or nothing matches.
 */
export function planArgumentRedaction(input: RedactionPlanInput): RedactionPlan {
  const types = typesForDestination(input.destinations, input.config);
  if (types === undefined || types.size === 0) {
    return { arguments: input.args, redactions: [] };
  }
  const token = input.config.policy?.redaction?.maskToken ?? 'REDACTED';
  const visibleFields = customerVisibleFieldNames(input.toolName, input.config);
  const cloned = cloneValue(input.args) as Record<string, unknown>;
  const redactions: RedactionRecord[] = [];

  for (const entry of walkArguments(input.args)) {
    if (typeof entry.value !== 'string' && typeof entry.value !== 'number') {
      continue;
    }
    if (isDestinationPath(input.toolName, entry.path, entry.key, input.config)) {
      continue;
    }
    const text = String(entry.value);
    if (
      visibleFields.has(pathLeaf(entry.path)) &&
      customerVisibleValue(text, input.session, input.destinations)
    ) {
      continue;
    }
    if (customerVisibleValue(text, input.session, input.destinations)) {
      continue;
    }
    const spans = spansForText(text, types, input.session).filter((span) => {
      const raw = text.slice(span.start, span.end);
      return !customerVisibleValue(raw, input.session, input.destinations);
    });
    if (spans.length === 0) {
      continue;
    }
    const masked = applySpans(text, spans, token);
    setAtPath(cloned, entry.path, typeof entry.value === 'number' ? masked : masked);
    const seen = new Set<string>();
    for (const span of spans) {
      const key = `${span.type}:${entry.path}`;
      if (seen.has(key)) {
        continue;
      }
      seen.add(key);
      redactions.push({ type: span.type, path: entry.path });
    }
  }

  return { arguments: cloned, redactions };
}

/** Mask redactable entities in a free-form string. Used by tests and helpers. */
export function redactText(
  text: string,
  session: SessionValueSource,
  types: ReadonlySet<RedactableEntityType> = new Set(DEFAULT_REDACTABLE_ENTITIES),
  token = 'REDACTED',
): { readonly text: string; readonly types: readonly RedactableEntityType[] } {
  const spans = spansForText(text, types, session);
  return {
    text: applySpans(text, spans, token),
    types: [...new Set(spans.map((span) => span.type))],
  };
}

/** Convenience wrapper around {@link planArgumentRedaction}. */
export function redactArguments(input: RedactionPlanInput): RedactionPlan {
  return planArgumentRedaction(input);
}

/** Detect redactable entity types present in text. */
export function detectRedactableEntities(
  text: string,
  session?: DetectionSession,
): readonly RedactableEntityType[] {
  const emptySession: SessionValueSource = session ?? {
    privateValues: new Set<string>(),
    privilegedValues: new Set<string>(),
    detectedSecrets: new Set<string>(),
  };
  const spans = spansForText(text, new Set(DEFAULT_REDACTABLE_ENTITIES), emptySession);
  return [...new Set(spans.map((span) => span.type))];
}
