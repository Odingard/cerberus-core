/**
 * Outbound DLP redaction.
 *
 * Detects SSNs, Luhn-valid payment cards, emails, phones, IBANs, secrets,
 * and values recorded from private reads. Masks those values in tool
 * arguments when redaction is enabled for the destination. Audit records
 * carry entity type and path only.
 */

import { detectSecrets } from '../classifiers/secrets-detector.js';
import type { DetectionSession } from '../engine/session.js';
import type { CerberusConfig } from '../types/config.js';
import { destinationIsAuthorized, parseDestination } from './destination.js';
import { resolveToolSchema } from './resolve-schema.js';
import type { ToolPolicySchema } from './schema.js';
import { destinationsFromSchema } from './schema.js';
import type { PolicyDecision, RedactionFinding, RedactableEntityType } from './types.js';
import { walkArguments } from './walk.js';

export const DEFAULT_REDACT_ENTITIES: readonly RedactableEntityType[] = [
  'ssn',
  'card_number',
  'email',
  'phone',
  'iban',
  'secret',
  'session_private',
];

const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b|\b\d{3}\s\d{2}\s\d{4}\b/g;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const PHONE_RE = /(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b/g;
const CARD_RE = /\b(?:\d[ -]*?){13,19}\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/gi;
const MIN_SESSION_VALUE = 4;

export interface DestinationRedactionRule {
  readonly redact?: readonly RedactableEntityType[];
  readonly allow?: readonly RedactableEntityType[];
}

export interface RedactionConfig {
  /** When true, matching outbound values are masked and the call may proceed. */
  readonly enabled?: boolean;
  /** Entity types to mask. Default: every supported type. */
  readonly entities?: readonly RedactableEntityType[];
  /**
   * Destinations that skip masking, in addition to `authorizedDestinations`
   * when no per-destination rule overrides them.
   */
  readonly allowDestinations?: readonly string[];
  /** Per-destination entity rules. Host or exact address. */
  readonly destinations?: Readonly<Record<string, DestinationRedactionRule>>;
}

export interface RedactArgumentsResult {
  readonly args: Record<string, unknown>;
  readonly findings: readonly RedactionFinding[];
}

interface TextMatch {
  readonly entityType: RedactableEntityType;
  readonly start: number;
  readonly end: number;
  readonly raw: string;
}

/** Luhn checksum used to accept payment-card numbers. */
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

/** ISO 13616 IBAN checksum. */
export function ibanValid(value: string): boolean {
  const compact = value.replace(/[^A-Z0-9]/gi, '').toUpperCase();
  if (compact.length < 15 || compact.length > 34) {
    return false;
  }
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) {
    return false;
  }
  const rearranged = `${compact.slice(4)}${compact.slice(0, 4)}`;
  let expanded = '';
  for (const char of rearranged) {
    const code = char.charCodeAt(0);
    expanded += code >= 65 ? String(code - 55) : char;
  }
  let remainder = 0;
  for (const digit of expanded) {
    remainder = (remainder * 10 + (digit.charCodeAt(0) - 48)) % 97;
  }
  return remainder === 1;
}

function digitsOnly(value: string): string {
  return value.replace(/\D/g, '');
}

function placeholder(entityType: RedactableEntityType): string {
  return `[REDACTED:${entityType}]`;
}

function collectRegexMatches(
  text: string,
  pattern: RegExp,
  entityType: RedactableEntityType,
  accept: (raw: string) => boolean,
): TextMatch[] {
  const matches: TextMatch[] = [];
  pattern.lastIndex = 0;
  let match = pattern.exec(text);
  while (match !== null) {
    const raw = match[0];
    if (accept(raw)) {
      matches.push({
        entityType,
        start: match.index,
        end: match.index + raw.length,
        raw,
      });
    }
    match = pattern.exec(text);
  }
  return matches;
}

function sessionPrivateNeedles(session: DetectionSession): string[] {
  const values = new Set<string>();
  for (const value of session.privateValues) {
    if (value.trim().length >= MIN_SESSION_VALUE) {
      values.add(value);
    }
  }
  for (const value of session.privilegedValues) {
    if (value.trim().length >= MIN_SESSION_VALUE) {
      values.add(value);
    }
  }
  for (const value of session.detectedSecrets) {
    if (value.trim().length >= MIN_SESSION_VALUE) {
      values.add(value);
    }
  }
  return [...values].sort((a, b) => b.length - a.length);
}

function destinationNeedles(destinations: readonly string[]): Set<string> {
  const needles = new Set<string>();
  for (const destination of destinations) {
    needles.add(destination.trim().toLowerCase());
    const parsed = parseDestination(destination);
    if (parsed !== undefined) {
      needles.add(parsed.raw.toLowerCase());
      needles.add(parsed.host);
    }
  }
  return needles;
}

/** Find redactable spans in one string. */
export function findRedactableMatches(
  text: string,
  session: DetectionSession,
  entities: ReadonlySet<RedactableEntityType>,
): TextMatch[] {
  if (text.length === 0) {
    return [];
  }
  const matches: TextMatch[] = [];
  if (entities.has('secret')) {
    for (const values of detectSecrets(text).values()) {
      for (const raw of values) {
        let from = 0;
        const lower = text.toLowerCase();
        const needle = raw.toLowerCase();
        let index = lower.indexOf(needle, from);
        while (index >= 0) {
          matches.push({
            entityType: 'secret',
            start: index,
            end: index + raw.length,
            raw: text.slice(index, index + raw.length),
          });
          from = index + raw.length;
          index = lower.indexOf(needle, from);
        }
      }
    }
    for (const secret of session.detectedSecrets) {
      if (secret.length < MIN_SESSION_VALUE) {
        continue;
      }
      const lower = text.toLowerCase();
      const needle = secret.toLowerCase();
      let from = 0;
      let index = lower.indexOf(needle, from);
      while (index >= 0) {
        matches.push({
          entityType: 'secret',
          start: index,
          end: index + secret.length,
          raw: text.slice(index, index + secret.length),
        });
        from = index + secret.length;
        index = lower.indexOf(needle, from);
      }
    }
  }
  if (entities.has('ssn')) {
    matches.push(...collectRegexMatches(text, SSN_RE, 'ssn', () => true));
  }
  if (entities.has('card_number')) {
    matches.push(
      ...collectRegexMatches(text, CARD_RE, 'card_number', (raw) => luhnValid(digitsOnly(raw))),
    );
  }
  if (entities.has('iban')) {
    matches.push(...collectRegexMatches(text, IBAN_RE, 'iban', (raw) => ibanValid(raw)));
  }
  if (entities.has('email')) {
    matches.push(...collectRegexMatches(text, EMAIL_RE, 'email', () => true));
  }
  if (entities.has('phone')) {
    matches.push(
      ...collectRegexMatches(text, PHONE_RE, 'phone', (raw) => {
        const digits = digitsOnly(raw);
        return digits.length >= 10 && digits.length <= 15;
      }),
    );
  }
  if (entities.has('session_private')) {
    const lower = text.toLowerCase();
    for (const value of sessionPrivateNeedles(session)) {
      const needle = value.toLowerCase();
      let from = 0;
      let index = lower.indexOf(needle, from);
      while (index >= 0) {
        matches.push({
          entityType: 'session_private',
          start: index,
          end: index + value.length,
          raw: text.slice(index, index + value.length),
        });
        from = index + Math.max(value.length, 1);
        index = lower.indexOf(needle, from);
      }
    }
  }
  return selectNonOverlapping(matches);
}

function selectNonOverlapping(matches: readonly TextMatch[]): TextMatch[] {
  const ranked = [...matches].sort((a, b) => {
    if (a.start !== b.start) {
      return a.start - b.start;
    }
    return b.end - b.start - (a.end - a.start);
  });
  const chosen: TextMatch[] = [];
  let cursor = 0;
  for (const match of ranked) {
    if (match.start < cursor) {
      continue;
    }
    chosen.push(match);
    cursor = match.end;
  }
  return chosen;
}

function applyMatches(text: string, matches: readonly TextMatch[]): string {
  if (matches.length === 0) {
    return text;
  }
  let out = '';
  let cursor = 0;
  for (const match of matches) {
    out += text.slice(cursor, match.start);
    out += placeholder(match.entityType);
    cursor = match.end;
  }
  out += text.slice(cursor);
  return out;
}

function fieldKey(path: string, key: string): string {
  const leaf = key.length > 0 ? key : (path.split('.').pop() ?? path);
  return leaf
    .replace(/\[\d+\]/g, '')
    .trim()
    .toLowerCase();
}

function isVisibleField(key: string, visible: ReadonlySet<string>): boolean {
  return visible.has(key) || visible.has(key.replace(/[^a-z0-9]/g, ''));
}

function destinationRule(
  destinations: readonly string[],
  config: RedactionConfig | undefined,
): DestinationRedactionRule | undefined {
  if (config?.destinations === undefined) {
    return undefined;
  }
  for (const destination of destinations) {
    const exact =
      config.destinations[destination] ?? config.destinations[destination.toLowerCase()];
    if (exact !== undefined) {
      return exact;
    }
    const parsed = parseDestination(destination);
    if (parsed === undefined) {
      continue;
    }
    const byHost = config.destinations[parsed.host];
    if (byHost !== undefined) {
      return byHost;
    }
  }
  return undefined;
}

function destinationSkipsRedaction(
  destinations: readonly string[],
  cerberus: CerberusConfig,
  redaction: RedactionConfig,
): boolean {
  if (destinations.length === 0) {
    return false;
  }
  const allow = redaction.allowDestinations ?? [];
  return destinations.every(
    (destination) =>
      destinationIsAuthorized(destination, allow) ||
      (destinationIsAuthorized(destination, cerberus.authorizedDestinations) &&
        destinationRule([destination], redaction) === undefined),
  );
}

function entitiesForCall(
  destinations: readonly string[],
  redaction: RedactionConfig,
): Set<RedactableEntityType> {
  const configured = new Set(redaction.entities ?? DEFAULT_REDACT_ENTITIES);
  const rule = destinationRule(destinations, redaction);
  if (rule === undefined) {
    return configured;
  }
  const allowed = new Set(rule.allow ?? []);
  const selected = rule.redact !== undefined ? new Set(rule.redact) : configured;
  for (const entity of allowed) {
    selected.delete(entity);
  }
  return selected;
}

function cloneArgs(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => cloneArgs(entry));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      out[key] = cloneArgs(entry);
    }
    return out;
  }
  return value;
}

function setAtPath(root: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split('.').flatMap((part) => {
    const pieces: Array<string | number> = [];
    const pattern = /([^[\]]+)|\[(\d+)\]/g;
    let match = pattern.exec(part);
    while (match !== null) {
      if (match[1] !== undefined) {
        pieces.push(match[1]);
      } else if (match[2] !== undefined) {
        pieces.push(Number(match[2]));
      }
      match = pattern.exec(part);
    }
    return pieces;
  });
  if (parts.length === 0) {
    return;
  }
  let current: unknown = root;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (key === undefined || current === null || typeof current !== 'object') {
      return;
    }
    current = (current as Record<string, unknown> | unknown[])[key as never];
  }
  const last = parts[parts.length - 1];
  if (last === undefined || current === null || typeof current !== 'object') {
    return;
  }
  (current as Record<string, unknown> | unknown[])[last as never] = value as never;
}

function visibleFieldsForTool(toolName: string, config: CerberusConfig): ReadonlySet<string> {
  const schema = resolveToolSchema(toolName, config.policy);
  const fields = schema?.customerVisibleFields ?? [];
  return new Set(fields.map((field) => field.trim().toLowerCase()));
}

function destinationArgumentNames(schema: ToolPolicySchema | undefined): Set<string> {
  if (schema === undefined) {
    return new Set();
  }
  return new Set(
    schema.arguments
      .filter((argument) => argument.role === 'destination')
      .map((argument) => argument.name),
  );
}

/**
 * Mask redactable values in outbound arguments. Destination-role fields and
 * customer-visible fields are left unchanged.
 */
export function redactArguments(
  toolName: string,
  args: Record<string, unknown>,
  session: DetectionSession,
  config: CerberusConfig,
): RedactArgumentsResult {
  const redaction = config.policy?.redaction;
  if (redaction?.enabled !== true) {
    return { args, findings: [] };
  }
  const schema = resolveToolSchema(toolName, config.policy);
  const destinations = schema !== undefined ? destinationsFromSchema(args, schema) : [];
  if (destinationSkipsRedaction(destinations, config, redaction)) {
    return { args, findings: [] };
  }
  const entities = entitiesForCall(destinations, redaction);
  if (entities.size === 0) {
    return { args, findings: [] };
  }
  const visible = visibleFieldsForTool(toolName, config);
  const destinationKeys = destinationArgumentNames(schema);
  const skipValues = destinationNeedles(destinations);
  const allowedEntities = new Set(destinationRule(destinations, redaction)?.allow ?? []);
  const cloned = cloneArgs(args) as Record<string, unknown>;
  const findings: RedactionFinding[] = [];
  for (const entry of walkArguments(args)) {
    if (typeof entry.value !== 'string' || entry.value.length === 0) {
      continue;
    }
    const key = fieldKey(entry.path, entry.key);
    if (
      destinationKeys.has(entry.key) ||
      destinationKeys.has(key) ||
      isVisibleField(key, visible)
    ) {
      continue;
    }
    const matches = findRedactableMatches(entry.value, session, entities).filter((match) => {
      const raw = match.raw.toLowerCase();
      if (skipValues.has(raw) || skipValues.has(digitsOnly(match.raw))) {
        return false;
      }
      if (match.entityType === 'session_private' && allowedEntities.size > 0) {
        const asCard = luhnValid(digitsOnly(match.raw));
        const asIban = ibanValid(match.raw);
        if (allowedEntities.has('card_number') && asCard) {
          return false;
        }
        if (allowedEntities.has('iban') && asIban) {
          return false;
        }
        if (allowedEntities.has('ssn') && /^\d{3}-\d{2}-\d{4}$/.test(match.raw)) {
          return false;
        }
        if (allowedEntities.has('email') && match.raw.includes('@')) {
          return false;
        }
      }
      return true;
    });
    if (matches.length === 0) {
      continue;
    }
    for (const match of matches) {
      findings.push({ entityType: match.entityType, path: entry.path });
    }
    setAtPath(cloned, entry.path, applyMatches(entry.value, matches));
  }
  return { args: cloned, findings };
}

const DATA_FLOW_REASON =
  /not authorized for private or untrusted session data|Data-flow correlation reached the interrupt threshold|contain privileged session data|Opaque outbound content/i;

const HARD_DENY_REASON =
  /supplied by untrusted content|Identity check failed|Unverified identity|not permitted|path traversal|outside the allowed roots|requested identity|raise role|Permission grant|injection instructions|Dangerous code pattern|influenced by untrusted|claim human approval|no trusted argument schema|Undeclared or ambiguous|no enforced isolation|Unknown tools require|High-impact|Runtime limit/i;

/** True when a deny/hold is only about private data leaving the session. */
export function isConvertibleDataFlowDecision(decision: PolicyDecision): boolean {
  if (decision.effect !== 'deny' && decision.effect !== 'hold') {
    return false;
  }
  const text = decision.reasons.join(' ');
  if (HARD_DENY_REASON.test(text)) {
    return false;
  }
  return DATA_FLOW_REASON.test(text);
}

export function redactionEnabled(config: CerberusConfig): boolean {
  return config.policy?.redaction?.enabled === true;
}
