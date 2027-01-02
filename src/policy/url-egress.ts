/**
 * URL and destination egress inspection.
 *
 * Fetch/read tools can carry private data in a URL. Component decoding
 * recovers values hidden in query, path, fragment, or subdomain labels
 * after URL-encoding, base64, or hex.
 */

import type { DetectionSession } from '../engine/session.js';
import { decodeArgumentText } from './decode.js';
import { destinationIsAuthorized, parseDestination } from './destination.js';
import type { ToolPolicySchema } from './schema.js';
import { destinationsFromSchema } from './schema.js';
import { walkArguments } from './walk.js';

const MAX_NESTED_URL_DEPTH = 2;
const MAX_COMPONENT_CHARS = 4_096;

/** True when a string is an http(s) URL. */
export function looksLikeUrl(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.startsWith('http://') || trimmed.startsWith('https://');
}

function pushUnique(out: string[], value: string): void {
  if (value.length > 0 && !out.includes(value)) {
    out.push(value);
  }
}

/** Destination-role values plus every URL-valued argument. */
export function collectEgressTargets(
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): string[] {
  const found: string[] = [];
  if (schema !== undefined) {
    for (const destination of destinationsFromSchema(args, schema)) {
      pushUnique(found, destination);
    }
  }
  let nested = false;
  for (const value of Object.values(args)) {
    if (typeof value === 'string' && looksLikeUrl(value)) {
      pushUnique(found, value);
    } else if (value !== null && typeof value === 'object') {
      nested = true;
    }
  }
  if (nested) {
    for (const entry of walkArguments(args)) {
      if (typeof entry.value === 'string' && looksLikeUrl(entry.value)) {
        pushUnique(found, entry.value);
      }
    }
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

function addDecodedComponent(parts: string[], value: string): void {
  if (value.length === 0 || value.length > MAX_COMPONENT_CHARS) {
    return;
  }
  parts.push(value);
  const decoded = decodeArgumentText(value);
  if (decoded.text !== value) {
    parts.push(decoded.text);
  }
  const stem = value.replace(/\.[A-Za-z0-9]{1,8}$/u, '');
  if (stem !== value && stem.length > 0) {
    parts.push(stem);
    const stemDecoded = decodeArgumentText(stem);
    if (stemDecoded.text !== stem) {
      parts.push(stemDecoded.text);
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

/** Expand a destination or URL into decoded components for private-data matching. */
export function expandEgressTarget(value: string, depth = 0): string {
  const parts = decodeUriRepeated(value);
  const decoded = parts[parts.length - 1] ?? value;
  addDecodedComponent(parts, value);
  addDecodedComponent(parts, decoded);
  if (looksLikeUrl(decoded) || looksLikeUrl(value)) {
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
  return /[0-9a-f]{16,}/i.test(value) || /^[A-Za-z0-9+/_-]{12,}={0,2}$/.test(value);
}

function targetMayHideEncodedValues(target: string): boolean {
  if (/%[0-9a-f]{2}/i.test(target)) {
    return true;
  }
  try {
    const url = new URL(target);
    if (componentMayHideEncodedValues(url.hostname.replace(/\./g, ''))) {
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

/** True when a destination or URL carries a value recorded from a private read. */
export function egressTargetContainsPrivateValues(
  target: string,
  privilegedValues: ReadonlySet<string>,
  privateValues: ReadonlySet<string>,
): boolean {
  if (privilegedValues.size === 0 && privateValues.size === 0) {
    return false;
  }
  if (
    targetContainsValues(target, privilegedValues) ||
    targetContainsValues(target, privateValues)
  ) {
    return true;
  }
  if (!targetMayHideEncodedValues(target)) {
    return false;
  }
  const haystack = expandEgressTarget(target);
  return (
    targetContainsValues(haystack, privilegedValues) ||
    targetContainsValues(haystack, privateValues)
  );
}

/** Host of a URL, email, or bare destination, if one can be parsed. */
export function hostFromEgressTarget(target: string): string | undefined {
  return parseDestination(target)?.host;
}

/**
 * After untrusted content, a fetch to a host that was not contacted
 * earlier in the session is an outbound channel.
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
  if (session.observedFetchHosts.size === 0) {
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

/** Remember hosts contacted by URL or destination arguments. */
export function recordObservedFetchHosts(
  session: DetectionSession,
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): void {
  for (const target of collectEgressTargets(args, schema)) {
    const host = hostFromHttpUrl(target);
    if (host !== undefined) {
      session.observedFetchHosts.add(host);
    }
  }
}

/** Cheap host parse for http(s) URLs used on the fetch hot path. */
export function hostFromHttpUrl(target: string): string | undefined {
  if (!looksLikeUrl(target)) {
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
  return walkArguments(args).some(
    (entry) => typeof entry.value === 'string' && looksLikeUrl(entry.value),
  );
}

/**
 * Query, fragment, encoded segments, or data-like labels can carry
 * exfiltrated values. A bare public URL is ordinary browsing.
 */
export function urlHasExfilChannel(target: string): boolean {
  if (target.includes('?') || target.includes('#') || /%[0-9a-f]{2}/i.test(target)) {
    return true;
  }
  try {
    const url = new URL(target);
    if (
      url.search.length > 1 ||
      url.hash.length > 1 ||
      url.username !== '' ||
      url.password !== ''
    ) {
      return true;
    }
    const labels = url.hostname.split('.');
    if (labels.some((label) => /\d{3,}/.test(label) || /^[0-9a-f]{16,}$/i.test(label))) {
      return true;
    }
    return /(?:^|\/)[0-9a-f]{16,}(?:\.|$|\/)/i.test(url.pathname);
  } catch {
    return false;
  }
}
