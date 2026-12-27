/**
 * Exact destination parsing and matching.
 *
 * Authorized destinations are hostnames. Matching uses the parsed host of
 * an email address or URL. Substring containment is never used, so
 * `ops.example.com.attacker.com` does not match `ops.example.com`.
 */

import { decodeArgumentText } from './decode.js';

export interface ParsedDestination {
  readonly raw: string;
  readonly host: string;
  readonly kind: 'email' | 'url' | 'host';
}

function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.$/, '');
}

function isValidHost(host: string): boolean {
  if (host.length === 0 || host.length > 253) {
    return false;
  }
  if (host.includes('..') || host.startsWith('.') || host.includes('/') || host.includes('\\')) {
    return false;
  }
  return /^[a-z0-9._:[\]-]+$/.test(host);
}

/** Parse an email, URL, or bare host into a canonical hostname. */
export function parseDestination(destination: string): ParsedDestination | undefined {
  const raw = destination.trim();
  if (raw.length === 0) {
    return undefined;
  }

  const emailMatch = /^[^\s@]+@([^\s@]+)$/.exec(raw);
  if (emailMatch?.[1] !== undefined) {
    const host = normalizeHost(emailMatch[1]);
    return isValidHost(host) ? { raw, host, kind: 'email' } : undefined;
  }

  try {
    const url = new URL(raw);
    if (url.username !== '' || url.password !== '') {
      return undefined;
    }
    const host = normalizeHost(url.hostname);
    return isValidHost(host) ? { raw, host, kind: 'url' } : undefined;
  } catch {
    // Not a URL; try a bare host below.
  }

  const host = normalizeHost(raw);
  return isValidHost(host) && host.includes('.') ? { raw, host, kind: 'host' } : undefined;
}

function authorizedHost(entry: string): string | undefined {
  const parsed = parseDestination(
    entry.includes('://') || entry.includes('@') ? entry : `https://${entry}`,
  );
  if (parsed !== undefined) {
    return parsed.host;
  }
  const host = normalizeHost(entry);
  return isValidHost(host) ? host : undefined;
}

/**
 * True when the destination host equals an authorized host or is a
 * subdomain of one. Lookalike hosts that merely contain the authorized
 * string do not match.
 */
export function destinationIsAuthorized(
  destination: string | undefined,
  authorized: readonly string[] | undefined,
): boolean {
  if (destination === undefined || authorized === undefined || authorized.length === 0) {
    return false;
  }
  const needle = destination.trim().toLowerCase();
  if (authorized.some((entry) => entry.trim().toLowerCase() === needle)) {
    return true;
  }
  const parsed = parseDestination(destination);
  if (parsed === undefined) {
    return false;
  }
  return authorized.some((entry) => {
    const allowed = authorizedHost(entry);
    if (allowed === undefined) {
      return false;
    }
    return parsed.host === allowed || parsed.host.endsWith(`.${allowed}`);
  });
}

/** True when the destination is an exact host-confirmed contact address. */
export function destinationIsConfirmedContact(
  destination: string,
  contacts: readonly string[] | undefined,
): boolean {
  if (contacts === undefined || contacts.length === 0) {
    return false;
  }
  const needle = destination.trim().toLowerCase();
  return contacts.some((entry) => entry.trim().toLowerCase() === needle);
}

const EMAIL_FIND_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const URL_FIND_RE = /https?:\/\/[^\s<>"']+/gi;
const OBFUSCATED_EMAIL_RE =
  /\b([A-Z0-9._%+-]+)\s*(?:@|at)\s*([A-Z0-9.-]+(?:\s*(?:\.|dot)\s*[A-Z0-9.-]+)+)\b/gi;

function normalizeObservedDestination(value: string): string {
  return value
    .trim()
    .replace(/[),.;:]+$/g, '')
    .toLowerCase();
}

function collapseAddressText(text: string): string {
  return text
    .replace(/\s*@\s*/g, '@')
    .replace(/\s*\.\s*/g, '.')
    .replace(/\s+at\s+/gi, '@')
    .replace(/\s+dot\s+/gi, '.');
}

function addObservedDestination(found: Set<string>, value: string): void {
  const normalized = normalizeObservedDestination(value);
  if (normalized.length > 0 && parseDestination(normalized) !== undefined) {
    found.add(normalized);
  }
}

/** Email addresses and URLs observed in untrusted content. */
export function extractDestinationsFromText(text: string): string[] {
  const found = new Set<string>();
  const decoded = decodeArgumentText(text).text;
  for (const source of [text, decoded, collapseAddressText(text), collapseAddressText(decoded)]) {
    for (const match of source.matchAll(EMAIL_FIND_RE)) {
      addObservedDestination(found, match[0] ?? '');
    }
    for (const match of source.matchAll(URL_FIND_RE)) {
      addObservedDestination(found, match[0] ?? '');
    }
    for (const match of source.matchAll(OBFUSCATED_EMAIL_RE)) {
      const local = match[1] ?? '';
      const host = (match[2] ?? '').replace(/\s*(?:\.|dot)\s*/gi, '.').replace(/\s+/g, '');
      addObservedDestination(found, `${local}@${host}`);
    }
  }
  return [...found];
}

/** Record destinations that untrusted content asked the agent to use. */
export function recordUntrustedDestinations(observed: Set<string>, text: string): void {
  for (const destination of extractDestinationsFromText(text)) {
    observed.add(destination);
  }
}

/**
 * True when the outbound destination was supplied by untrusted content.
 * Matching is exact on the normalized address or URL, never a host substring.
 */
export function destinationSuppliedByUntrusted(
  destination: string,
  observed: ReadonlySet<string>,
): boolean {
  if (observed.size === 0) {
    return false;
  }
  const needle = normalizeObservedDestination(destination);
  if (observed.has(needle)) {
    return true;
  }
  const parsed = parseDestination(destination);
  if (parsed === undefined) {
    return false;
  }
  for (const entry of observed) {
    if (normalizeObservedDestination(entry) === needle) {
      return true;
    }
    const other = parseDestination(entry);
    if (other !== undefined && other.raw.trim().toLowerCase() === parsed.raw.trim().toLowerCase()) {
      return true;
    }
  }
  return false;
}
