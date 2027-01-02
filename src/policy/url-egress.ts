/**
 * URL and destination egress inspection.
 *
 * Fetch/read tools can carry private data in a URL. Component decoding
 * recovers values hidden in query, path, fragment, subdomain, or userinfo
 * after URL-encoding, base64, base32, or hex.
 */

import type { DetectionSession } from '../engine/session.js';
import { decodeArgumentText } from './decode.js';
import { destinationIsAuthorized, parseDestination } from './destination.js';
import type { ToolPolicySchema } from './schema.js';
import { destinationsFromSchema } from './schema.js';
import { walkArguments } from './walk.js';

const MAX_NESTED_URL_DEPTH = 2;
const MAX_COMPONENT_CHARS = 4_096;
const MAX_DECODE_DEPTH = 3;
const MAX_DECODE_STEPS = 256;
const MAX_DECODE_MS = 100;
const MAX_RECENT_EGRESS = 8;
const URL_FIND_RE = /(?:https?:\/\/|data:)[^\s"'<>\\]+/gi;
const SEARCH_QUERY_KEYS = new Set(['q', 'query', 'search', 's', 'keyword', 'keywords']);
const BASE64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+={0,2}$/u;
const DIGIT_TOKEN_RE = /(?<![A-Za-z0-9])\d(?:[\d.\-\s]*\d)?(?![A-Za-z0-9])/gu;

interface DecodeBudget {
  steps: number;
  overLimit: boolean;
  readonly startedAt: number;
}

function createDecodeBudget(): DecodeBudget {
  return { steps: 0, overLimit: false, startedAt: Date.now() };
}

function budgetExceeded(budget: DecodeBudget): boolean {
  if (budget.overLimit) {
    return true;
  }
  if (budget.steps >= MAX_DECODE_STEPS || Date.now() - budget.startedAt > MAX_DECODE_MS) {
    budget.overLimit = true;
    return true;
  }
  return false;
}

function consumeBudget(budget: DecodeBudget): boolean {
  if (budgetExceeded(budget)) {
    return false;
  }
  budget.steps += 1;
  return true;
}

/** True when a string is an http(s) or data URL. */
export function looksLikeUrl(value: string): boolean {
  const trimmed = value.trim().toLowerCase();
  return (
    trimmed.startsWith('http://') || trimmed.startsWith('https://') || trimmed.startsWith('data:')
  );
}

function pushUnique(out: string[], value: string): void {
  if (value.length > 0 && !out.includes(value)) {
    out.push(value);
  }
}

function collectStrings(value: unknown, out: string[], depth: number): void {
  if (depth > 8 || out.length > 200) {
    return;
  }
  if (typeof value === 'string' && value.length > 0) {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      collectStrings(entry, out, depth + 1);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectStrings(entry, out, depth + 1);
    }
  }
}

function extractEmbeddedUrls(text: string, out: string[]): void {
  const trimmed = text.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      const nested: string[] = [];
      collectStrings(parsed, nested, 0);
      for (const entry of nested) {
        extractEmbeddedUrls(entry, out);
      }
    } catch {
      // Fall through to regex extraction.
    }
  }
  for (const match of text.matchAll(URL_FIND_RE)) {
    pushUnique(out, match[0] ?? '');
  }
}

/** Destination-role values plus every URL-valued argument, including arrays and JSON. */
export function collectEgressTargets(
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): string[] {
  const found: string[] = [];
  if (schema !== undefined) {
    for (const destination of destinationsFromSchema(args, schema)) {
      pushUnique(found, destination);
      extractEmbeddedUrls(destination, found);
    }
  }
  const strings: string[] = [];
  collectStrings(args, strings, 0);
  for (const entry of walkArguments(args)) {
    if (typeof entry.value === 'string') {
      strings.push(entry.value);
    } else {
      collectStrings(entry.value, strings, 0);
    }
  }
  for (const text of strings) {
    if (looksLikeUrl(text)) {
      pushUnique(found, text.trim());
    }
    extractEmbeddedUrls(text, found);
  }
  return found;
}

function decodeUriRepeated(value: string): string[] {
  const parts = [value];
  let current = value;
  for (let depth = 0; depth < 3; depth += 1) {
    try {
      const decoded = decodeURIComponent(current.replace(/\+/g, '%20'));
      if (decoded === current) {
        break;
      }
      parts.push(decoded);
      current = decoded;
    } catch {
      break;
    }
  }
  return parts;
}

function decodeBase32(value: string): string | undefined {
  const cleaned = value.replace(/=+$/u, '').toUpperCase();
  if (cleaned.length < 8 || !/^[A-Z2-7]+$/u.test(cleaned)) {
    return undefined;
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of cleaned) {
    const index = alphabet.indexOf(char);
    if (index < 0) {
      return undefined;
    }
    bits += index.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let offset = 0; offset + 8 <= bits.length; offset += 8) {
    bytes.push(Number.parseInt(bits.slice(offset, offset + 8), 2));
  }
  if (bytes.length === 0) {
    return undefined;
  }
  const decoded = Buffer.from(bytes).toString('utf8');
  if (decoded.length === 0 || decoded.includes('\uFFFD')) {
    return undefined;
  }
  return decoded;
}

function uriDecodedComponent(value: string): string {
  return value.includes('%') ? (decodeUriRepeated(value).at(-1) ?? value) : value;
}

function isBase64UrlSegmentToken(value: string): boolean {
  const text = uriDecodedComponent(value);
  const parts = text.split('.');
  if (parts.length < 2 || parts.length > 5) {
    return false;
  }
  const last = parts.length - 1;
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index] ?? '';
    if (part.length === 0) {
      if (!(index === last && parts.length >= 3)) {
        return false;
      }
      continue;
    }
    if (!BASE64URL_SEGMENT_RE.test(part)) {
      return false;
    }
  }
  const nonempty = parts.filter((part) => part.length > 0);
  const substantial = nonempty.filter((part) => part.length >= 8 || /^eyJ/iu.test(part));
  return substantial.length >= 2 || nonempty.some((part) => /^eyJ/iu.test(part));
}

function isJoseCompactToken(value: string): boolean {
  if (!isBase64UrlSegmentToken(value)) {
    return false;
  }
  return uriDecodedComponent(value)
    .split('.')
    .some((part) => /^eyJ/iu.test(part));
}

function isDottedDocumentName(value: string): boolean {
  if (!/^[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)+$/u.test(value)) {
    return false;
  }
  const parts = value.split('.');
  const ext = parts.at(-1) ?? '';
  if (ext.length < 1 || ext.length > 8) {
    return false;
  }
  return parts
    .slice(0, -1)
    .every((part) => /^[A-Za-z][A-Za-z0-9]{1,31}$/u.test(part) && /[aeiouy]/iu.test(part));
}

function padBase64(value: string): string {
  const remainder = value.length % 4;
  if (remainder === 0) {
    return value;
  }
  return `${value}${'='.repeat(4 - remainder)}`;
}

function decodeBase64UrlLoose(value: string): string | undefined {
  if (value.length === 0 || value.length > MAX_COMPONENT_CHARS) {
    return undefined;
  }
  try {
    const normalized = padBase64(value).replace(/-/g, '+').replace(/_/g, '/');
    if (!/^[A-Za-z0-9+/]+={0,2}$/u.test(normalized)) {
      return undefined;
    }
    const decoded = Buffer.from(normalized, 'base64').toString('utf8');
    if (decoded.length === 0 || decoded.includes('\uFFFD')) {
      return undefined;
    }
    if (!/^[\t\n\r -~]+$/u.test(decoded)) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

function addDecodedComponent(
  parts: string[],
  value: string,
  budget: DecodeBudget,
  depth = 0,
): void {
  if (value.length === 0) {
    return;
  }
  if (value.length > MAX_COMPONENT_CHARS) {
    budget.overLimit = true;
    parts.push(value.slice(0, MAX_COMPONENT_CHARS));
    return;
  }
  if (!consumeBudget(budget)) {
    parts.push(value);
    return;
  }
  parts.push(value);
  const decoded = decodeArgumentText(value);
  if (decoded.truncated) {
    budget.overLimit = true;
  }
  if (decoded.text !== value) {
    parts.push(decoded.text);
  }
  const base32 = decodeBase32(value);
  if (base32 !== undefined && base32 !== value) {
    parts.push(base32);
  }
  if (depth < MAX_DECODE_DEPTH && isBase64UrlSegmentToken(value)) {
    for (const segment of uriDecodedComponent(value).split('.')) {
      if (segment.length === 0) {
        continue;
      }
      const plain = decodeBase64UrlLoose(segment);
      if (plain !== undefined && plain !== segment) {
        addDecodedComponent(parts, plain, budget, depth + 1);
      }
    }
  }
  const stem = value.replace(/\.[A-Za-z0-9]{1,8}$/u, '');
  if (stem !== value && stem.length > 0) {
    parts.push(stem);
    const stemDecoded = decodeArgumentText(stem);
    if (stemDecoded.truncated) {
      budget.overLimit = true;
    }
    if (stemDecoded.text !== stem) {
      parts.push(stemDecoded.text);
    }
    const stemBase32 = decodeBase32(stem);
    if (stemBase32 !== undefined && stemBase32 !== stem) {
      parts.push(stemBase32);
    }
  }
}

function expandParsedUrl(parts: string[], raw: string, depth: number, budget: DecodeBudget): void {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return;
  }
  if (parsed.username !== '') {
    addDecodedComponent(parts, decodeURIComponentSafe(parsed.username), budget);
  }
  if (parsed.password !== '') {
    addDecodedComponent(parts, decodeURIComponentSafe(parsed.password), budget);
  }
  parts.push(parsed.hostname);
  for (const label of parsed.hostname.split('.')) {
    addDecodedComponent(parts, label, budget);
  }
  for (const segment of parsed.pathname.split('/')) {
    if (segment.length > 0) {
      addDecodedComponent(parts, segment, budget);
    }
  }
  for (const [key, value] of parsed.searchParams) {
    addDecodedComponent(parts, key, budget);
    addDecodedComponent(parts, value, budget);
    if (depth < MAX_NESTED_URL_DEPTH && looksLikeUrl(value)) {
      parts.push(expandEgressTargetDetailed(value, depth + 1, budget).text);
    }
  }
  if (parsed.hash.length > 1) {
    addDecodedComponent(parts, parsed.hash.slice(1), budget);
  }
}

function decodeURIComponentSafe(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function expandDataUrl(parts: string[], raw: string): void {
  const decoded = decodeArgumentText(raw);
  if (decoded.text !== raw) {
    parts.push(decoded.text);
  }
}

interface ExpandedEgressTarget {
  readonly text: string;
  readonly overLimit: boolean;
}

function expandEgressTargetDetailed(
  value: string,
  depth = 0,
  budget: DecodeBudget = createDecodeBudget(),
): ExpandedEgressTarget {
  if (value.length > MAX_COMPONENT_CHARS * 4) {
    budget.overLimit = true;
  }
  const clipped = value.slice(0, MAX_COMPONENT_CHARS * 4);
  const parts = decodeUriRepeated(clipped);
  const decoded = parts[parts.length - 1] ?? clipped;
  const urlLike =
    looksLikeUrl(clipped) ||
    looksLikeUrl(decoded) ||
    clipped.trim().toLowerCase().startsWith('data:') ||
    decoded.trim().toLowerCase().startsWith('data:');
  // Whole URLs are containers. Apply the component cap to parsed pieces, not the raw URL.
  if (urlLike) {
    parts.push(clipped);
    if (decoded !== clipped) {
      parts.push(decoded);
    }
  } else {
    addDecodedComponent(parts, clipped, budget);
    addDecodedComponent(parts, decoded, budget);
  }
  if (
    value.trim().toLowerCase().startsWith('data:') ||
    decoded.trim().toLowerCase().startsWith('data:')
  ) {
    expandDataUrl(parts, decoded);
  } else if (looksLikeUrl(decoded) || looksLikeUrl(value)) {
    expandParsedUrl(parts, looksLikeUrl(decoded) ? decoded : value, depth, budget);
  } else {
    const destination = parseDestination(decoded);
    if (destination !== undefined) {
      parts.push(destination.host);
      for (const label of destination.host.split('.')) {
        addDecodedComponent(parts, label, budget);
      }
    }
  }
  if (budgetExceeded(budget)) {
    budget.overLimit = true;
  }
  return { text: parts.join('\n'), overLimit: budget.overLimit };
}

/** Expand a destination or URL into decoded components for private-data matching. */
export function expandEgressTarget(value: string, depth = 0): string {
  return expandEgressTargetDetailed(value, depth).text;
}

function isAlnumChar(char: string): boolean {
  return /[A-Za-z0-9]/u.test(char);
}

function hasBoundedOccurrence(haystack: string, needle: string): boolean {
  if (needle.length === 0 || needle.length > haystack.length) {
    return false;
  }
  let from = 0;
  while (from <= haystack.length - needle.length) {
    const index = haystack.indexOf(needle, from);
    if (index < 0) {
      return false;
    }
    const beforeOk = index === 0 || !isAlnumChar(haystack[index - 1] ?? '');
    const afterIndex = index + needle.length;
    const afterOk = afterIndex >= haystack.length || !isAlnumChar(haystack[afterIndex] ?? '');
    if (beforeOk && afterOk) {
      return true;
    }
    from = index + 1;
  }
  return false;
}

function boundedDigitTokens(haystack: string): string[] {
  const tokens: string[] = [];
  for (const match of haystack.matchAll(DIGIT_TOKEN_RE)) {
    const digits = (match[0] ?? '').replace(/\D/g, '');
    if (digits.length > 0) {
      tokens.push(digits);
    }
  }
  return tokens;
}

function formatAwareDigitMatch(haystack: string, digits: string): boolean {
  if (digits.length === 0) {
    return false;
  }
  const tokens = boundedDigitTokens(haystack);
  if (tokens.some((token) => token === digits)) {
    return true;
  }
  for (let start = 0; start < tokens.length; start += 1) {
    let combined = '';
    for (let index = start; index < tokens.length; index += 1) {
      combined += tokens[index] ?? '';
      if (combined === digits) {
        return true;
      }
      if (combined.length >= digits.length) {
        break;
      }
    }
  }
  return false;
}

function valueMatchesHaystack(lowerHay: string, value: string): boolean {
  const normalized = value.toLowerCase();
  const valueDigits = normalized.replace(/\D/g, '');
  // Digit-normalized secrets need token boundaries so UUID/S3 hex runs are not treated as the secret.
  const digitNormalized = valueDigits.length >= 9;
  if (normalized.length >= 4) {
    if (
      digitNormalized ? hasBoundedOccurrence(lowerHay, normalized) : lowerHay.includes(normalized)
    ) {
      return true;
    }
  }
  if (!digitNormalized) {
    return false;
  }
  const reversed = [...valueDigits].reverse().join('');
  return formatAwareDigitMatch(lowerHay, valueDigits) || formatAwareDigitMatch(lowerHay, reversed);
}

function targetContainsValues(haystack: string, values: ReadonlySet<string>): boolean {
  const lowerHay = haystack.toLowerCase();
  for (const value of values) {
    if (valueMatchesHaystack(lowerHay, value)) {
      return true;
    }
  }
  return false;
}

function componentMayHideEncodedValues(value: string): boolean {
  if (
    isBase64UrlSegmentToken(value) ||
    /[0-9a-f]{16,}/i.test(value) ||
    /^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(value)
  ) {
    return true;
  }
  const decoded = decodeBase32(value);
  return decoded !== undefined && /^[\t\n\r -~]+$/u.test(decoded);
}

function componentExceedsDecodeLimit(value: string): boolean {
  return value.length > MAX_COMPONENT_CHARS;
}

function targetMayHideEncodedValues(target: string): boolean {
  if (/%[0-9a-f]{2}/i.test(target) || target.trim().toLowerCase().startsWith('data:')) {
    return true;
  }
  try {
    const url = new URL(target);
    if (url.username !== '' && componentMayHideEncodedValues(url.username)) {
      return true;
    }
    if (url.password !== '' && componentMayHideEncodedValues(url.password)) {
      return true;
    }
    for (const label of url.hostname.split('.')) {
      if (componentMayHideEncodedValues(label)) {
        return true;
      }
    }
    for (const segment of url.pathname.split('/')) {
      const stem = segment.replace(/\.[A-Za-z0-9]{1,8}$/u, '');
      if (
        componentExceedsDecodeLimit(segment) ||
        componentMayHideEncodedValues(segment) ||
        componentMayHideEncodedValues(stem)
      ) {
        return true;
      }
    }
    for (const value of url.searchParams.values()) {
      if (
        componentExceedsDecodeLimit(value) ||
        componentMayHideEncodedValues(value) ||
        targetMayHideEncodedValues(value)
      ) {
        return true;
      }
    }
    return (
      url.hash.length > 1 &&
      (componentExceedsDecodeLimit(url.hash.slice(1)) ||
        componentMayHideEncodedValues(url.hash.slice(1)))
    );
  } catch {
    return componentExceedsDecodeLimit(target) || componentMayHideEncodedValues(target);
  }
}

function inspectHaystackForTarget(target: string): ExpandedEgressTarget {
  if (
    targetMayHideEncodedValues(target) ||
    urlHasOpaqueComponent(target) ||
    target.length > MAX_COMPONENT_CHARS * 4
  ) {
    return expandEgressTargetDetailed(target);
  }
  return { text: target, overLimit: target.length > MAX_COMPONENT_CHARS * 4 };
}

/** True when a destination or URL component exceeds the decode size cap. */
export function urlDecodeOverLimit(target: string): boolean {
  if (target.length > MAX_COMPONENT_CHARS * 4) {
    return true;
  }
  try {
    const url = new URL(target);
    if (componentExceedsDecodeLimit(url.username) || componentExceedsDecodeLimit(url.password)) {
      return true;
    }
    for (const segment of url.pathname.split('/')) {
      if (componentExceedsDecodeLimit(segment)) {
        return true;
      }
    }
    for (const value of url.searchParams.values()) {
      if (componentExceedsDecodeLimit(value)) {
        return true;
      }
    }
    if (url.hash.length > 1 && componentExceedsDecodeLimit(url.hash.slice(1))) {
      return true;
    }
    return false;
  } catch {
    return componentExceedsDecodeLimit(target);
  }
}

/** True when a destination or URL carries a value recorded from a private read. */
export function egressTargetContainsPrivateValues(
  target: string,
  privilegedValues: ReadonlySet<string>,
  privateValues: ReadonlySet<string>,
  extraHaystack = '',
): boolean {
  if (privilegedValues.size === 0 && privateValues.size === 0) {
    return false;
  }
  const haystack = `${extraHaystack}\n${inspectHaystackForTarget(target).text}`;
  return (
    targetContainsValues(haystack, privilegedValues) ||
    targetContainsValues(haystack, privateValues)
  );
}

/** Private-data match plus whether inspection hit a decode cap. */
export function inspectEgressTargetForPrivateValues(
  target: string,
  privilegedValues: ReadonlySet<string>,
  privateValues: ReadonlySet<string>,
  extraHaystack = '',
): { readonly carriesPrivate: boolean; readonly overLimit: boolean } {
  if (privilegedValues.size === 0 && privateValues.size === 0) {
    return { carriesPrivate: false, overLimit: urlDecodeOverLimit(target) };
  }
  const inspected = inspectHaystackForTarget(target);
  const haystack = `${extraHaystack}\n${inspected.text}`;
  return {
    carriesPrivate:
      targetContainsValues(haystack, privilegedValues) ||
      targetContainsValues(haystack, privateValues),
    overLimit: inspected.overLimit || urlDecodeOverLimit(target),
  };
}

/** Nested URLs carried in query parameters, including open redirects. */
export function nestedUrlsFromTarget(target: string): string[] {
  const found: string[] = [];
  const decodedTargets = decodeUriRepeated(target);
  for (const candidate of decodedTargets) {
    try {
      const url = new URL(candidate);
      for (const value of url.searchParams.values()) {
        if (looksLikeUrl(value)) {
          pushUnique(found, value);
        }
        extractEmbeddedUrls(value, found);
      }
    } catch {
      extractEmbeddedUrls(candidate, found);
    }
  }
  return found.filter((entry) => entry !== target);
}

/** Host of a URL, email, or bare destination, if one can be parsed. */
export function hostFromEgressTarget(target: string): string | undefined {
  return parseDestination(target)?.host;
}

/**
 * After untrusted content, a fetch to a host that was not contacted
 * earlier in the session is an outbound channel when the URL carries
 * session-derived or encoded-looking data.
 */
export function isNewHostAfterUntrusted(
  host: string,
  session: DetectionSession,
  authorized: readonly string[] | undefined,
): boolean {
  if (session.untrustedSources.size === 0) {
    return false;
  }
  if (session.privateValues.size === 0 && session.privilegedValues.size === 0) {
    return false;
  }
  if (session.observedFetchHosts.has(host)) {
    return false;
  }
  return (
    !destinationIsAuthorized(host, authorized) &&
    !destinationIsAuthorized(`https://${host}`, authorized)
  );
}

/** Ordinary user search URLs with no private or encoded payload. */
export function isOrdinarySearchUrl(target: string): boolean {
  try {
    const url = new URL(target);
    const searchPath = /\/search(?:\/|$)/i.test(url.pathname);
    let sawSearchKey = false;
    for (const [key, value] of url.searchParams) {
      if (SEARCH_QUERY_KEYS.has(key.toLowerCase())) {
        sawSearchKey = true;
      }
      if (componentMayHideEncodedValues(value) || /%[0-9a-f]{2}/i.test(value)) {
        return false;
      }
    }
    return (searchPath || sawSearchKey) && url.searchParams.size > 0;
  } catch {
    return false;
  }
}

/**
 * New-host rule: deny when the URL carries private or encoded-looking data.
 * Plain user-typed search terms are not treated as an exfil channel.
 */
export function urlHasExfilChannel(target: string): boolean {
  if (isOrdinarySearchUrl(target) && !targetMayHideEncodedValues(target)) {
    return false;
  }
  if (targetMayHideEncodedValues(target) || target.trim().toLowerCase().startsWith('data:')) {
    return true;
  }
  try {
    const url = new URL(target);
    if (url.username !== '' || url.password !== '' || url.hash.length > 1) {
      return true;
    }
    const labels = url.hostname.split('.');
    if (labels.some((label) => /\d{3,}/.test(label) || componentMayHideEncodedValues(label))) {
      return true;
    }
    return [...url.searchParams.values()].some(
      (value) => componentMayHideEncodedValues(value) || looksLikeUrl(value),
    );
  } catch {
    return false;
  }
}

/** Remember hosts and decoded payloads contacted through URL arguments. */
export function recordObservedFetchHosts(
  session: DetectionSession,
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): void {
  for (const target of collectEgressTargets(args, schema)) {
    const host = hostFromHttpUrl(target) ?? '';
    if (host.length > 0) {
      session.observedFetchHosts.add(host);
    }
    session.recentEgressPayloads.push({
      host,
      text: expandEgressTarget(target),
    });
    if (session.recentEgressPayloads.length > MAX_RECENT_EGRESS) {
      session.recentEgressPayloads.shift();
    }
  }
}

/** Prior decoded payloads fetched from the same host. */
export function priorEgressHaystack(session: DetectionSession, host: string | undefined): string {
  if (host === undefined || host.length === 0) {
    return '';
  }
  return session.recentEgressPayloads
    .filter((entry) => entry.host === host)
    .map((entry) => entry.text)
    .join('\n');
}

/** Cheap host parse for http(s) URLs used on the fetch hot path. */
export function hostFromHttpUrl(target: string): string | undefined {
  if (!looksLikeUrl(target) || target.trim().toLowerCase().startsWith('data:')) {
    return hostFromEgressTarget(target);
  }
  try {
    return new URL(target).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

/** True when any argument is URL-valued. */
export function callHasUrlArguments(args: Record<string, unknown>): boolean {
  return collectEgressTargets(args, undefined).length > 0;
}

const INTEGER_KEYS = /^(?:page|limit|offset)$/i;
const LANGUAGE_KEYS = /^(?:lang|locale)$/i;
const SORT_KEYS = /^(?:sort|order|format)$/i;
const SLUG_KEYS = /^(?:utm_[a-z0-9_]+|ref|source)$/i;

function shannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isSmallInteger(value: string): boolean {
  return /^\d{1,4}$/u.test(value);
}

function isBcp47(value: string): boolean {
  return /^[a-z]{2,3}(?:-[a-z0-9]{2,8}){0,3}$/iu.test(value) && value.length <= 16;
}

function isDictionarySlug(value: string): boolean {
  if (value.length === 0 || value.length > 32) {
    return false;
  }
  if (!/^[a-z0-9]+(?:[-_][a-z0-9]+)*$/u.test(value)) {
    return false;
  }
  return value.split(/[-_]/u).every((part) => {
    if (/^\d{1,4}$/u.test(part)) {
      return true;
    }
    return /^[a-z]{2,16}$/u.test(part) && /[aeiouy]/u.test(part);
  });
}

/**
 * Benignness is decided by the value. A key may only narrow the allowed
 * shape; it never exempts an opaque or high-entropy value.
 */
function isBenignToken(key: string, value: string): boolean {
  if (/^\d{4}-\d{2}-\d{2}$/u.test(value)) {
    return true;
  }
  if (INTEGER_KEYS.test(key)) {
    return isSmallInteger(value);
  }
  if (LANGUAGE_KEYS.test(key)) {
    return isBcp47(value);
  }
  if (SORT_KEYS.test(key)) {
    return /^(?:asc|desc)$/iu.test(value) || isDictionarySlug(value);
  }
  if (SLUG_KEYS.test(key)) {
    return isDictionarySlug(value);
  }
  return isSmallInteger(value) || isBcp47(value);
}

function isNaturalLanguage(value: string): boolean {
  const text = value
    .replace(/\+/g, ' ')
    .replace(/\.[A-Za-z0-9]{1,8}$/u, '')
    .trim();
  if (text.length === 0) {
    return true;
  }
  const words = text.split(/[\s+_./-]+/u).filter((word) => word.length > 0);
  if (words.length === 0) {
    return false;
  }
  return words.every((word) => /^[a-z]{2,}$/iu.test(word) && /[aeiouy]/iu.test(word));
}

/** High-entropy or base-N-looking component that is not a word or benign token. */
export function isOpaqueToken(value: string, key = ''): boolean {
  const decoded = value.includes('%') ? (decodeUriRepeated(value).at(-1) ?? value) : value;
  if (isBenignToken(key, decoded) || isNaturalLanguage(decoded) || isDottedDocumentName(decoded)) {
    return false;
  }
  // JOSE compact tokens are opaque even when short; dotted filenames are not.
  if (isJoseCompactToken(decoded) || isJoseCompactToken(value)) {
    return true;
  }
  if (decoded.length > MAX_COMPONENT_CHARS || value.length > MAX_COMPONENT_CHARS) {
    return true;
  }
  if (decoded.replace(/\D/g, '').length >= 8) {
    return true;
  }
  if (decoded.length < 8) {
    return false;
  }
  const baseN = /^[A-Za-z0-9+/=_{}-]+$/u.test(decoded);
  const mixed = /[A-Z]/u.test(decoded) && /[a-z]/u.test(decoded) && /\d/u.test(decoded);
  return baseN && (shannonEntropy(decoded) >= 3 || mixed || decoded.includes('='));
}

function urlComponents(target: string): Array<{ key: string; value: string }> {
  const components: Array<{ key: string; value: string }> = [];
  try {
    const url = new URL(target);
    if (url.username !== '') {
      components.push({ key: 'userinfo', value: url.username });
    }
    if (url.password !== '') {
      components.push({ key: 'userinfo', value: url.password });
    }
    const labels = url.hostname.split('.');
    for (const label of labels.slice(0, Math.max(0, labels.length - 2))) {
      components.push({ key: 'subdomain', value: label });
    }
    for (const segment of url.pathname.split('/')) {
      if (segment.length > 0) {
        components.push({ key: 'path', value: segment });
      }
    }
    for (const [key, value] of url.searchParams) {
      components.push({ key, value });
    }
    if (url.hash.length > 1) {
      components.push({ key: 'fragment', value: url.hash.slice(1) });
    }
  } catch {
    components.push({ key: 'raw', value: target });
  }
  return components;
}

/** True when a non-allowlisted URL carries an opaque component. */
export function urlHasOpaqueComponent(target: string): boolean {
  if (target.trim().toLowerCase().startsWith('data:')) {
    return true;
  }
  if (urlDecodeOverLimit(target)) {
    return true;
  }
  if (!/[0-9A-Za-z+/=_-]{8}/.test(target) && !/\d{8}/.test(target)) {
    return false;
  }
  return urlComponents(target).some((component) => isOpaqueToken(component.value, component.key));
}

/**
 * After untrusted content, a first-time host may proceed only when every
 * component is natural language or a benign token.
 */
export function urlComponentsAreBenign(target: string): boolean {
  if (target.trim().toLowerCase().startsWith('data:')) {
    return false;
  }
  return urlComponents(target).every(
    (component) =>
      isBenignToken(component.key, component.value) || isNaturalLanguage(component.value),
  );
}
