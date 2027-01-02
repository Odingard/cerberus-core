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

function addDecodedComponent(parts: string[], value: string): void {
  if (value.length === 0 || value.length > MAX_COMPONENT_CHARS) {
    return;
  }
  parts.push(value);
  const decoded = decodeArgumentText(value);
  if (decoded.text !== value) {
    parts.push(decoded.text);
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

function valueMatchesHaystack(lowerHay: string, hayDigits: string, value: string): boolean {
  const normalized = value.toLowerCase();
  if (normalized.length >= 4 && lowerHay.includes(normalized)) {
    return true;
  }
  const valueDigits = normalized.replace(/\D/g, '');
  return valueDigits.length >= 9 && hayDigits.includes(valueDigits);
}

function targetContainsValues(haystack: string, values: ReadonlySet<string>): boolean {
  const lowerHay = haystack.toLowerCase();
  const hayDigits = lowerHay.replace(/\D/g, '');
  for (const value of values) {
    if (valueMatchesHaystack(lowerHay, hayDigits, value)) {
      return true;
    }
  }
  return false;
}

function componentMayHideEncodedValues(value: string): boolean {
  if (/[0-9a-f]{16,}/i.test(value) || /^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(value)) {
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
  return targetMayHideEncodedValues(target) || looksLikeUrl(target)
    ? expandEgressTarget(target)
    : target;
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
  const haystack = `${extraHaystack}\n${haystackForTarget(target)}`;
  return (
    targetContainsValues(haystack, privilegedValues) ||
    targetContainsValues(haystack, privateValues)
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
