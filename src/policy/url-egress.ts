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
const MAX_RECENT_EGRESS = 8;
const URL_FIND_RE = /(?:https?:\/\/|data:)[^\s"'<>\\]+/gi;
const SEARCH_QUERY_KEYS = new Set(['q', 'query', 'search', 's', 'keyword', 'keywords']);
const BASE64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+={0,2}$/u;
const EMBEDDED_JWT_RE =
  /(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?)/gu;
const TOKEN_CHAR_RE = /[0-9A-Za-z]/u;
const FORMATTED_DIGIT_TOKEN_RE = /(?<![0-9A-Za-z])\d+(?:[-./\s]\d+)+(?![0-9A-Za-z])/gu;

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

function jwtOrJwsSegments(value: string): string[] | undefined {
  const compactValue = value.trim();
  if (!compactValue.includes('.')) {
    return undefined;
  }
  const segments = compactValue.split('.');
  if (segments.length !== 2 && segments.length !== 3) {
    return undefined;
  }
  for (let index = 0; index < segments.length; index += 1) {
    const part = segments[index] ?? '';
    if (part.length === 0) {
      if (segments.length === 3 && index === segments.length - 1) {
        continue;
      }
      return undefined;
    }
    if (!BASE64URL_SEGMENT_RE.test(part)) {
      return undefined;
    }
  }
  const header = segments[0] ?? '';
  const payload = segments[1] ?? '';
  if (!header.startsWith('eyJ') && !(header.length >= 8 && payload.length >= 8)) {
    return undefined;
  }
  return segments;
}

function decodedSegmentLooksLikeJson(part: string): boolean {
  const decoded = decodeArgumentText(part);
  const text = (decoded.text.split('\n').at(-1) ?? decoded.text).trim();
  return text.startsWith('{') || text.startsWith('[');
}

function isJwtOrJwsShaped(value: string): boolean {
  const segments = jwtOrJwsSegments(value);
  if (segments === undefined) {
    return false;
  }
  const header = segments[0] ?? '';
  if (header.startsWith('eyJ')) {
    return true;
  }
  return segments.some((part) => part.length > 0 && decodedSegmentLooksLikeJson(part));
}

function embeddedJwtTokens(value: string): string[] {
  const found: string[] = [];
  if (jwtOrJwsSegments(value) !== undefined) {
    found.push(value.trim());
  }
  for (const match of value.matchAll(EMBEDDED_JWT_RE)) {
    const token = match[1] ?? '';
    if (token.length > 0 && jwtOrJwsSegments(token) !== undefined && !found.includes(token)) {
      found.push(token);
    }
  }
  return found;
}

function urlHasBase64UrlSegments(target: string): boolean {
  return urlComponents(target).some(
    (component) =>
      jwtOrJwsSegments(component.value) !== undefined ||
      embeddedJwtTokens(component.value).length > 0,
  );
}

function decodeExceededLimits(value: string): boolean {
  return value.length > MAX_COMPONENT_CHARS;
}

function addDecodedComponent(parts: string[], value: string): void {
  if (value.length === 0) {
    return;
  }
  if (value.length > MAX_COMPONENT_CHARS) {
    parts.push(value.slice(0, MAX_COMPONENT_CHARS));
    return;
  }
  parts.push(value);
  const decoded = decodeArgumentText(value);
  if (decoded.text !== value) {
    parts.push(decoded.text);
  }
  for (const token of embeddedJwtTokens(value)) {
    const jwtDecoded = decodeArgumentText(token);
    if (jwtDecoded.text !== token) {
      parts.push(jwtDecoded.text);
    }
  }
  const base32 = decodeBase32(value);
  if (base32 !== undefined && base32 !== value) {
    parts.push(base32);
  }
  const stem = value.replace(/\.[A-Za-z0-9]{1,8}$/u, '');
  if (stem !== value && stem.length > 0) {
    parts.push(stem);
    const stemDecoded = decodeArgumentText(stem);
    if (stemDecoded.text !== stem) {
      parts.push(stemDecoded.text);
    }
    const stemBase32 = decodeBase32(stem);
    if (stemBase32 !== undefined && stemBase32 !== stem) {
      parts.push(stemBase32);
    }
  }
}

function expandParsedUrl(parts: string[], raw: string, depth: number): void {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return;
  }
  if (parsed.username !== '') {
    addDecodedComponent(parts, decodeURIComponentSafe(parsed.username));
  }
  if (parsed.password !== '') {
    addDecodedComponent(parts, decodeURIComponentSafe(parsed.password));
  }
  parts.push(parsed.hostname);
  for (const label of parsed.hostname.split('.')) {
    addDecodedComponent(parts, label);
  }
  for (const segment of parsed.pathname.split('/')) {
    if (segment.length > 0) {
      addDecodedComponent(parts, segment);
    }
  }
  for (const [key, value] of parsed.searchParams) {
    addDecodedComponent(parts, key);
    addDecodedComponent(parts, value);
    if (depth < MAX_NESTED_URL_DEPTH && looksLikeUrl(value)) {
      parts.push(expandEgressTarget(value, depth + 1));
    }
  }
  if (parsed.hash.length > 1) {
    addDecodedComponent(parts, parsed.hash.slice(1));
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

/** Expand a destination or URL into decoded components for private-data matching. */
export function expandEgressTarget(value: string, depth = 0): string {
  const parts = decodeUriRepeated(value);
  const decoded = parts[parts.length - 1] ?? value;
  addDecodedComponent(parts, value);
  addDecodedComponent(parts, decoded);
  if (
    value.trim().toLowerCase().startsWith('data:') ||
    decoded.trim().toLowerCase().startsWith('data:')
  ) {
    expandDataUrl(parts, decoded);
  } else if (looksLikeUrl(decoded) || looksLikeUrl(value)) {
    expandParsedUrl(parts, looksLikeUrl(decoded) ? decoded : value, depth);
  } else {
    const destination = parseDestination(decoded);
    if (destination !== undefined) {
      parts.push(destination.host);
      for (const label of destination.host.split('.')) {
        addDecodedComponent(parts, label);
      }
    }
  }
  return parts.join('\n');
}

function isTokenChar(char: string | undefined): boolean {
  return char !== undefined && TOKEN_CHAR_RE.test(char);
}

function appearsAsOwnToken(haystack: string, needle: string): boolean {
  if (needle.length === 0) {
    return false;
  }
  let from = 0;
  while (from <= haystack.length - needle.length) {
    const index = haystack.indexOf(needle, from);
    if (index < 0) {
      return false;
    }
    const before = index > 0 ? haystack[index - 1] : undefined;
    const afterIndex = index + needle.length;
    const after = afterIndex < haystack.length ? haystack[afterIndex] : undefined;
    if (!isTokenChar(before) && !isTokenChar(after)) {
      return true;
    }
    from = index + 1;
  }
  return false;
}

function digitsOnly(value: string): string {
  return value.replace(/\D/g, '');
}

function hasFormatAwareDigitToken(haystack: string, digits: string, reversed: string): boolean {
  for (const match of haystack.matchAll(FORMATTED_DIGIT_TOKEN_RE)) {
    const tokenDigits = digitsOnly(match[0] ?? '');
    if (tokenDigits === digits || tokenDigits === reversed) {
      return true;
    }
  }
  return false;
}

function isAlphanumericValue(value: string): boolean {
  return /^[0-9a-z]+$/iu.test(value);
}

function valueMatchesHaystack(lowerHay: string, value: string): boolean {
  const normalized = value.toLowerCase();
  if (normalized.length >= 4) {
    if (isAlphanumericValue(normalized)) {
      if (appearsAsOwnToken(lowerHay, normalized)) {
        return true;
      }
    } else if (lowerHay.includes(normalized)) {
      return true;
    }
  }
  const valueDigits = digitsOnly(normalized);
  if (valueDigits.length < 9) {
    return false;
  }
  const reversed = [...valueDigits].reverse().join('');
  if (appearsAsOwnToken(lowerHay, valueDigits) || appearsAsOwnToken(lowerHay, reversed)) {
    return true;
  }
  return hasFormatAwareDigitToken(lowerHay, valueDigits, reversed);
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

function targetContainsSplitDigits(haystack: string, values: ReadonlySet<string>): boolean {
  const hayDigits = haystack.toLowerCase().replace(/\D/g, '');
  for (const value of values) {
    const valueDigits = digitsOnly(value.toLowerCase());
    if (valueDigits.length < 9) {
      continue;
    }
    const reversed = [...valueDigits].reverse().join('');
    if (hayDigits.includes(valueDigits) || hayDigits.includes(reversed)) {
      return true;
    }
  }
  return false;
}

function componentMayHideEncodedValues(value: string): boolean {
  if (
    /[0-9a-f]{16,}/i.test(value) ||
    /^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(value) ||
    isJwtOrJwsShaped(value) ||
    decodeExceededLimits(value)
  ) {
    return true;
  }
  const decoded = decodeBase32(value);
  return decoded !== undefined && /^[\t\n\r -~]+$/u.test(decoded);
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
      if (componentMayHideEncodedValues(segment) || componentMayHideEncodedValues(stem)) {
        return true;
      }
    }
    for (const value of url.searchParams.values()) {
      if (componentMayHideEncodedValues(value) || targetMayHideEncodedValues(value)) {
        return true;
      }
    }
    return url.hash.length > 1 && componentMayHideEncodedValues(url.hash.slice(1));
  } catch {
    return componentMayHideEncodedValues(target);
  }
}

function haystackForTarget(target: string): string {
  return targetMayHideEncodedValues(target) ||
    urlHasOpaqueComponent(target) ||
    urlDecodeExceededLimits(target) ||
    urlHasBase64UrlSegments(target)
    ? expandEgressTarget(target)
    : target;
}

function urlDecodeExceededLimits(target: string): boolean {
  if (target.length > MAX_COMPONENT_CHARS * 4) {
    return true;
  }
  return urlComponents(target).some((component) => decodeExceededLimits(component.value));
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
  const currentHaystack = haystackForTarget(target);
  if (
    targetContainsValues(currentHaystack, privilegedValues) ||
    targetContainsValues(currentHaystack, privateValues)
  ) {
    return true;
  }
  if (extraHaystack.length === 0) {
    return false;
  }
  const combined = `${extraHaystack}\n${currentHaystack}`;
  return (
    targetContainsValues(combined, privilegedValues) ||
    targetContainsValues(combined, privateValues) ||
    targetContainsSplitDigits(combined, privilegedValues) ||
    targetContainsSplitDigits(combined, privateValues)
  );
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
  if (isBenignToken(key, decoded) || isNaturalLanguage(decoded)) {
    return false;
  }
  if (
    isJwtOrJwsShaped(decoded) ||
    embeddedJwtTokens(decoded).some((token) => isJwtOrJwsShaped(token))
  ) {
    return true;
  }
  if (decodeExceededLimits(decoded) || decodeExceededLimits(value)) {
    return true;
  }
  if (
    (decoded.length >= 64 || value.length >= 64) &&
    (decodeArgumentText(decoded).truncated || decodeArgumentText(value).truncated)
  ) {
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
  if (urlDecodeExceededLimits(target)) {
    return true;
  }
  if (!/[0-9A-Za-z+/=_.-]{8}/.test(target) && !/\d{8}/.test(target)) {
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
