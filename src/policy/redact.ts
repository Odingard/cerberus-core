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
import { destinationsFromSchema, resolvedArgumentRole } from './schema.js';
import type {
  DestinationRedactionRule,
  RedactableEntityType,
  RedactionConfig,
  RedactionRecord,
} from './types.js';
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

const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b|\b\d{3}\s\d{2}\s\d{4}\b/g;
const BARE_SSN_RE = /\b\d{9}\b/g;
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

function asciiDecimalDigit(char: string): string | undefined {
  const normalized = char.normalize('NFKC');
  if (normalized.length === 1 && normalized >= '0' && normalized <= '9') {
    return normalized;
  }
  if (!/\p{Nd}/u.test(char)) {
    return undefined;
  }
  const start = char.codePointAt(0);
  if (start === undefined) {
    return undefined;
  }
  let code: number = start;
  let value = 0;
  while (value < 9) {
    const previous: number = code - 1;
    if (previous < 0 || !/\p{Nd}/u.test(String.fromCodePoint(previous))) {
      break;
    }
    code = previous;
    value += 1;
  }
  return String(value);
}

interface NormalizedText {
  readonly text: string;
  readonly origin: readonly number[];
}

function isAscii(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    if (value.charCodeAt(index) > 127) {
      return false;
    }
  }
  return true;
}

/** NFKC plus Unicode decimal digits mapped to ASCII, with original indexes. */
export function normalizeForDetection(value: string): NormalizedText {
  if (isAscii(value)) {
    return { text: value, origin: [] };
  }
  const origin: number[] = [];
  let text = '';
  for (let index = 0; index < value.length;) {
    const code = value.codePointAt(index);
    if (code === undefined) {
      break;
    }
    const char = String.fromCodePoint(code);
    const width = char.length;
    const piece = [...char.normalize('NFKC')]
      .map((entry) => asciiDecimalDigit(entry) ?? entry)
      .join('');
    for (let offset = 0; offset < piece.length; offset += 1) {
      origin.push(index);
    }
    text += piece;
    index += width;
  }
  return { text, origin };
}

function mapSpanToOriginal(
  original: string,
  normalized: NormalizedText,
  start: number,
  end: number,
): { start: number; end: number } {
  if (normalized.origin.length === 0) {
    return { start, end };
  }
  if (start >= normalized.origin.length) {
    return { start: original.length, end: original.length };
  }
  const origStart = normalized.origin[start] ?? 0;
  const last = normalized.origin[Math.min(end, normalized.origin.length) - 1] ?? origStart;
  const lastCode = original.codePointAt(last);
  const lastWidth = lastCode === undefined ? 1 : String.fromCodePoint(lastCode).length;
  return { start: origStart, end: last + lastWidth };
}

function digitsOnly(value: string): string {
  return (isAscii(value) ? value : normalizeForDetection(value).text).replace(/\D/g, '');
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
  destination: string,
  config: RedactionConfig | undefined,
): DestinationRedactionRule | undefined {
  if (config?.destinations === undefined) {
    return undefined;
  }
  for (const rule of config.destinations) {
    if (destinationMatches(destination, rule.destination)) {
      return rule;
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

function typesForOneDestination(
  destination: string,
  config: CerberusConfig,
  enabled: ReadonlySet<RedactableEntityType>,
): ReadonlySet<RedactableEntityType> {
  const redaction = config.policy?.redaction;
  const rule = matchingRule(destination, redaction);
  if (rule !== undefined) {
    const allowed = destinationAllowlisted([destination], config)
      ? new Set(rule.allow ?? [])
      : new Set<RedactableEntityType>();
    const requested = rule.entities ?? [...enabled];
    return new Set(requested.filter((type) => enabled.has(type) && !allowed.has(type)));
  }
  if (destinationAllowlisted([destination], config)) {
    return new Set();
  }
  return enabled;
}

/** Entity types that must still be masked for these destinations. */
export function typesForDestination(
  destinations: readonly string[],
  config: CerberusConfig,
): ReadonlySet<RedactableEntityType> | undefined {
  const redaction = config.policy?.redaction;
  if (redaction?.enabled !== true) {
    return undefined;
  }
  const enabled = enabledEntities(redaction);
  if (destinations.length === 0) {
    return enabled;
  }
  const union = new Set<RedactableEntityType>();
  for (const destination of destinations) {
    for (const type of typesForOneDestination(destination, config, enabled)) {
      union.add(type);
    }
  }
  return union;
}

/**
 * Residual detection uses the full default sensitive set, minus only the
 * types an authorized destination explicitly allows. Unauthorized allow-rules
 * do not exempt any type.
 */
export function residualTypesForDestinations(
  destinations: readonly string[],
  config: CerberusConfig,
): ReadonlySet<RedactableEntityType> {
  if (config.policy?.redaction?.enabled !== true) {
    return new Set();
  }
  const full = new Set(DEFAULT_REDACTABLE_ENTITIES);
  if (destinations.length === 0) {
    return full;
  }
  const union = new Set<RedactableEntityType>();
  for (const destination of destinations) {
    if (destinationAllowlisted([destination], config)) {
      const rule = matchingRule(destination, config.policy?.redaction);
      if (rule === undefined) {
        continue;
      }
      const allowed = new Set(rule.allow ?? []);
      for (const type of full) {
        if (!allowed.has(type)) {
          union.add(type);
        }
      }
      continue;
    }
    for (const type of full) {
      union.add(type);
    }
  }
  return union;
}

/** True when an allow-rule matches a destination that is not authorized. */
export function hasUnauthorizedAllowRule(
  destinations: readonly string[],
  config: CerberusConfig,
): boolean {
  const redaction = config.policy?.redaction;
  if (redaction?.enabled !== true) {
    return false;
  }
  return destinations.some((destination) => {
    const rule = matchingRule(destination, redaction);
    return (
      rule !== undefined &&
      (rule.allow?.length ?? 0) > 0 &&
      !destinationAllowlisted([destination], config)
    );
  });
}

const VISIBLE_FIELD_CACHE = new WeakMap<object, Map<string, ReadonlySet<string>>>();
const NO_POLICY = {};

function customerVisibleFieldNames(toolName: string, config: CerberusConfig): ReadonlySet<string> {
  const cacheKey = config.policy ?? NO_POLICY;
  let byTool = VISIBLE_FIELD_CACHE.get(cacheKey);
  if (byTool === undefined) {
    byTool = new Map();
    VISIBLE_FIELD_CACHE.set(cacheKey, byTool);
  }
  const cached = byTool.get(toolName);
  if (cached !== undefined) {
    return cached;
  }
  const declared = resolveToolSchema(toolName, config.policy)?.customerVisibleFields;
  const fields = declared ?? DEFAULT_CUSTOMER_VISIBLE_FIELDS;
  const visible = new Set(fields.map((field) => field.trim().toLowerCase()));
  byTool.set(toolName, visible);
  return visible;
}

const DIGIT_GAP_RE = new Map<string, RegExp>();

function digitGapPattern(digits: string): RegExp {
  const cached = DIGIT_GAP_RE.get(digits);
  if (cached !== undefined) {
    cached.lastIndex = 0;
    return cached;
  }
  const pattern = new RegExp(digits.split('').join('\\D*'), 'g');
  if (DIGIT_GAP_RE.size >= 1024) {
    DIGIT_GAP_RE.clear();
  }
  DIGIT_GAP_RE.set(digits, pattern);
  return pattern;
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
  if (recipients.length === 0) {
    return false;
  }
  const lower = value.trim().toLowerCase();
  return recipients.every((recipient) => {
    const record = session.trustedCustomerRecords.find((entry) => entry.email === recipient);
    return record !== undefined && record.values.some((entry) => entry.toLowerCase() === lower);
  });
}

function collectRegexSpans(
  original: string,
  normalized: NormalizedText,
  pattern: RegExp,
  type: RedactableEntityType,
  out: Span[],
): void {
  pattern.lastIndex = 0;
  let match = pattern.exec(normalized.text);
  while (match !== null) {
    const raw = match[0];
    const mapped = mapSpanToOriginal(original, normalized, match.index, match.index + raw.length);
    if (type === 'card_number') {
      const digits = digitsOnly(raw);
      if (luhnValid(digits)) {
        out.push({ start: mapped.start, end: mapped.end, type });
      }
    } else if (type === 'phone') {
      const digits = digitsOnly(raw);
      if (digits.length >= 10 && digits.length <= 15) {
        out.push({ start: mapped.start, end: mapped.end, type });
      }
    } else if (type === 'ssn') {
      const digits = digitsOnly(raw);
      if (digits.length === 9 && !luhnValid(digits)) {
        out.push({ start: mapped.start, end: mapped.end, type });
      }
    } else {
      out.push({ start: mapped.start, end: mapped.end, type });
    }
    match = pattern.exec(normalized.text);
  }
}

function collectSecretSpans(original: string, normalized: NormalizedText, out: Span[]): void {
  const secrets = detectSecrets(normalized.text);
  for (const values of secrets.values()) {
    for (const value of values) {
      let from = 0;
      const lowerText = normalized.text.toLowerCase();
      const lowerValue = value.toLowerCase();
      while (from < normalized.text.length) {
        const index = lowerText.indexOf(lowerValue, from);
        if (index < 0) {
          break;
        }
        const mapped = mapSpanToOriginal(original, normalized, index, index + value.length);
        out.push({ start: mapped.start, end: mapped.end, type: 'secret' });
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

function namedTypesIn(text: string): ReadonlySet<RedactableEntityType> {
  const normalized = normalizeForDetection(text);
  const spans: Span[] = [];
  collectRegexSpans(text, normalized, SSN_RE, 'ssn', spans);
  collectRegexSpans(text, normalized, CARD_RE, 'card_number', spans);
  collectRegexSpans(text, normalized, EMAIL_RE, 'email', spans);
  collectRegexSpans(text, normalized, IBAN_RE, 'iban', spans);
  collectRegexSpans(text, normalized, PHONE_RE, 'phone', spans);
  collectSecretSpans(text, normalized, spans);
  return new Set(spans.map((span) => span.type));
}

function sessionMatchExempt(raw: string, types: ReadonlySet<RedactableEntityType>): boolean {
  if (
    types.has('ssn') &&
    types.has('card_number') &&
    types.has('email') &&
    types.has('phone') &&
    types.has('iban') &&
    types.has('secret')
  ) {
    return false;
  }
  const named = namedTypesIn(raw);
  if (named.size === 0) {
    return false;
  }
  return [...named].every((type) => !types.has(type));
}

function nextChar(
  text: string,
  index: number,
): { readonly char: string; readonly width: number } | undefined {
  if (index >= text.length) {
    return undefined;
  }
  const code = text.codePointAt(index);
  if (code === undefined) {
    return undefined;
  }
  const char = String.fromCodePoint(code);
  return { char, width: char.length };
}

function prevIndex(text: string, index: number): number {
  if (index <= 0) {
    return 0;
  }
  const previous = index - 1;
  const code = text.charCodeAt(previous);
  if (code >= 0xdc00 && code <= 0xdfff && previous > 0) {
    return previous - 1;
  }
  return previous;
}

function isDigitChar(char: string): boolean {
  return asciiDecimalDigit(char) !== undefined;
}

function isTokenBodyChar(char: string): boolean {
  return isDigitChar(char) || /[\p{L}_@+%]/u.test(char);
}

function separatorJoinsToken(text: string, index: number, char: string, width: number): boolean {
  const before = nextChar(text, prevIndex(text, index));
  const after = nextChar(text, index + width);
  if (before === undefined || after === undefined) {
    return false;
  }
  if (char === ' ') {
    return isDigitChar(before.char) && isDigitChar(after.char);
  }
  if (char === '-' || char === '.') {
    return isTokenBodyChar(before.char) && isTokenBodyChar(after.char);
  }
  return false;
}

/** Expand a session match to the surrounding contiguous token. */
function expandContiguousToken(
  text: string,
  start: number,
  end: number,
): { readonly start: number; readonly end: number } {
  let left = start;
  let right = end;
  while (right < text.length) {
    const current = nextChar(text, right);
    if (current === undefined) {
      break;
    }
    if (isTokenBodyChar(current.char)) {
      right += current.width;
      continue;
    }
    if (separatorJoinsToken(text, right, current.char, current.width)) {
      right += current.width;
      continue;
    }
    break;
  }
  while (left > 0) {
    const previous = prevIndex(text, left);
    const current = nextChar(text, previous);
    if (current === undefined) {
      break;
    }
    if (isTokenBodyChar(current.char)) {
      left = previous;
      continue;
    }
    if (separatorJoinsToken(text, previous, current.char, current.width)) {
      left = previous;
      continue;
    }
    break;
  }
  return { start: left, end: right };
}

function pushSessionSpan(
  text: string,
  start: number,
  end: number,
  types: ReadonlySet<RedactableEntityType>,
  type: RedactableEntityType,
  out: Span[],
): void {
  const expanded = expandContiguousToken(text, start, end);
  const raw = text.slice(expanded.start, expanded.end);
  if (sessionMatchExempt(raw, types)) {
    return;
  }
  out.push({ start: expanded.start, end: expanded.end, type });
}

function collectSessionSpans(
  text: string,
  session: SessionValueSource,
  types: ReadonlySet<RedactableEntityType>,
  out: Span[],
): void {
  const normalized = normalizeForDetection(text);
  const lower = normalized.text.toLowerCase();
  const hayDigits = digitsOnly(normalized.text);
  const values = new Set<string>([
    ...session.privateValues,
    ...session.privilegedValues,
    ...session.detectedSecrets,
  ]);
  for (const value of values) {
    const needle = (isAscii(value) ? value : normalizeForDetection(value).text)
      .trim()
      .toLowerCase();
    if (needle.length < 4) {
      continue;
    }
    let from = 0;
    while (from < lower.length) {
      const index = lower.indexOf(needle, from);
      if (index < 0) {
        break;
      }
      const mapped = mapSpanToOriginal(text, normalized, index, index + needle.length);
      pushSessionSpan(text, mapped.start, mapped.end, types, 'session_private', out);
      from = index + needle.length;
    }
    const digits = digitsOnly(needle);
    if (digits.length >= 9) {
      if (hayDigits.includes(digits)) {
        const formatted = digitGapPattern(digits);
        let match = formatted.exec(normalized.text);
        while (match !== null) {
          const mapped = mapSpanToOriginal(
            text,
            normalized,
            match.index,
            match.index + match[0].length,
          );
          pushSessionSpan(
            text,
            mapped.start,
            mapped.end,
            types,
            types.has('ssn') && digits.length === 9 ? 'ssn' : 'session_private',
            out,
          );
          match = formatted.exec(normalized.text);
        }
      }
    }
  }
}

function collectBareSessionSsn(
  text: string,
  session: SessionValueSource,
  types: ReadonlySet<RedactableEntityType>,
  out: Span[],
): void {
  if (!types.has('ssn') && !types.has('session_private')) {
    return;
  }
  const recorded = new Set<string>();
  for (const value of [
    ...session.privateValues,
    ...session.privilegedValues,
    ...session.detectedSecrets,
  ]) {
    const digits = digitsOnly(value);
    if (digits.length === 9) {
      recorded.add(digits);
    }
  }
  if (recorded.size === 0) {
    return;
  }
  const normalized = normalizeForDetection(text);
  BARE_SSN_RE.lastIndex = 0;
  let match = BARE_SSN_RE.exec(normalized.text);
  while (match !== null) {
    if (recorded.has(match[0]) && !luhnValid(match[0])) {
      const mapped = mapSpanToOriginal(
        text,
        normalized,
        match.index,
        match.index + match[0].length,
      );
      out.push({ start: mapped.start, end: mapped.end, type: 'ssn' });
    }
    match = BARE_SSN_RE.exec(normalized.text);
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
  const normalized = normalizeForDetection(text);
  if (types.has('ssn')) {
    collectRegexSpans(text, normalized, SSN_RE, 'ssn', spans);
    collectBareSessionSsn(text, session, types, spans);
  }
  if (types.has('card_number')) {
    collectRegexSpans(text, normalized, CARD_RE, 'card_number', spans);
  }
  if (types.has('email')) {
    collectRegexSpans(text, normalized, EMAIL_RE, 'email', spans);
  }
  if (types.has('iban')) {
    collectRegexSpans(text, normalized, IBAN_RE, 'iban', spans);
  }
  if (types.has('phone')) {
    collectRegexSpans(text, normalized, PHONE_RE, 'phone', spans);
  }
  if (types.has('secret')) {
    collectSecretSpans(text, normalized, spans);
  }
  if (types.has('session_private')) {
    collectSessionSpans(text, session, types, spans);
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

function maskScalar(
  value: string | number,
  path: string,
  key: string,
  input: RedactionPlanInput,
  types: ReadonlySet<RedactableEntityType>,
  token: string,
  visibleFields: ReadonlySet<string>,
  redactions: RedactionRecord[],
): string | number {
  if (isDestinationPath(input.toolName, path, key, input.config)) {
    return value;
  }
  const text = String(value);
  if (
    visibleFields.has(pathLeaf(path)) &&
    customerVisibleValue(text, input.session, input.destinations)
  ) {
    return value;
  }
  if (customerVisibleValue(text, input.session, input.destinations)) {
    return value;
  }
  const spans = spansForText(text, types, input.session).filter((span) => {
    const raw = text.slice(span.start, span.end);
    return !customerVisibleValue(raw, input.session, input.destinations);
  });
  if (spans.length === 0) {
    return value;
  }
  const seen = new Set<string>();
  for (const span of spans) {
    const recordKey = `${span.type}:${path}`;
    if (seen.has(recordKey)) {
      continue;
    }
    seen.add(recordKey);
    redactions.push({ type: span.type, path });
  }
  return applySpans(text, spans, token);
}

function maskValue(
  value: unknown,
  path: string,
  key: string,
  input: RedactionPlanInput,
  types: ReadonlySet<RedactableEntityType>,
  token: string,
  visibleFields: ReadonlySet<string>,
  redactions: RedactionRecord[],
  depth: number,
): unknown {
  if (depth > 8) {
    return value;
  }
  if (typeof value === 'string' || typeof value === 'number') {
    return maskScalar(value, path, key, input, types, token, visibleFields, redactions);
  }
  if (Array.isArray(value)) {
    return value.map((entry, index) =>
      maskValue(
        entry,
        `${path}[${String(index)}]`,
        key,
        input,
        types,
        token,
        visibleFields,
        redactions,
        depth + 1,
      ),
    );
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [childKey, child] of Object.entries(value as Record<string, unknown>)) {
      const childPath = path.length === 0 ? childKey : `${path}.${childKey}`;
      out[childKey] = maskValue(
        child,
        childPath,
        childKey,
        input,
        types,
        token,
        visibleFields,
        redactions,
        depth + 1,
      );
    }
    return out;
  }
  return value;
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
  const redactions: RedactionRecord[] = [];
  const masked = maskValue(
    cloneValue(input.args),
    '',
    '',
    input,
    types,
    token,
    visibleFields,
    redactions,
    0,
  );
  return { arguments: masked as Record<string, unknown>, redactions };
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

/** Destinations declared on the tool schema, used to plan outbound masking. */
function destinationsForCall(
  toolName: string,
  args: Record<string, unknown>,
  config: CerberusConfig,
): string[] {
  const schema = resolveToolSchema(toolName, config.policy);
  return schema !== undefined ? destinationsFromSchema(args, schema) : [];
}

/**
 * Mask one tool call when redaction is enabled. Returns the original arguments
 * when redaction is off or nothing matches.
 */
export function redactCallArguments(
  toolName: string,
  args: Record<string, unknown>,
  session: DetectionSession,
  config: CerberusConfig,
): RedactionPlan {
  if (config.policy?.redaction?.enabled !== true) {
    return { arguments: args, redactions: [] };
  }
  return planArgumentRedaction({
    toolName,
    args,
    destinations: destinationsForCall(toolName, args, config),
    session,
    config,
  });
}

function collectArgumentTexts(value: unknown, out: string[], depth: number): void {
  if (depth > 8 || out.length > 200) {
    return;
  }
  if (typeof value === 'string' || typeof value === 'number') {
    out.push(String(value));
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      collectArgumentTexts(entry, out, depth + 1);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectArgumentTexts(entry, out, depth + 1);
    }
  }
}

/** True when masked arguments still contain a redactable or session-private value. */
export function argumentsHaveResidualSensitive(
  args: Record<string, unknown>,
  session: DetectionSession,
  types: ReadonlySet<RedactableEntityType> = new Set(DEFAULT_REDACTABLE_ENTITIES),
  destinations: readonly string[] = [],
): boolean {
  const allowed = new Set(destinations.map((entry) => entry.trim().toLowerCase()));
  const texts: string[] = [];
  collectArgumentTexts(args, texts, 0);
  for (const text of texts) {
    if (allowed.has(text.trim().toLowerCase())) {
      continue;
    }
    if (customerVisibleValue(text, session, destinations)) {
      continue;
    }
    const spans = spansForText(text, types, session).filter((span) => {
      const raw = text.slice(span.start, span.end);
      return !customerVisibleValue(raw, session, destinations);
    });
    if (spans.length > 0) {
      return true;
    }
  }
  return false;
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
