/**
 * URL and destination sinks on any capability.
 *
 * A fetch or read tool can still send data out through a URL. These helpers
 * collect destination-role arguments and URL-valued arguments so the PDP
 * and L3 classifier can inspect them with the same private-data checks
 * used for outbound tools.
 */

import type { DetectionSession } from '../engine/session.js';
import { parseDestination } from './destination.js';
import { destinationsFromSchema, type ToolPolicySchema } from './schema.js';
import { walkArguments } from './walk.js';

const URL_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

/** True when a string is an absolute URL. */
export function isUrlValued(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return false;
  }
  if (URL_SCHEME_RE.test(trimmed)) {
    return true;
  }
  return parseDestination(trimmed)?.kind === 'url';
}

function maybeUrl(value: string): boolean {
  return value.includes('://');
}

function topLevelHasUrl(args: Record<string, unknown>): boolean {
  for (const value of Object.values(args)) {
    if (typeof value === 'string' && maybeUrl(value)) {
      return true;
    }
    if (value !== null && typeof value === 'object') {
      return true;
    }
  }
  return false;
}

/** Every URL-valued string in the call arguments, including nested fields. */
export function collectUrlValuedArguments(args: Record<string, unknown>): string[] {
  if (!topLevelHasUrl(args)) {
    return [];
  }
  const found: string[] = [];
  for (const entry of walkArguments(args)) {
    if (typeof entry.value === 'string' && maybeUrl(entry.value) && isUrlValued(entry.value)) {
      found.push(entry.value);
    }
  }
  return found;
}

/**
 * Destination-role values plus any URL-valued argument, including calls
 * whose schema labels the URL as a resource.
 */
export function collectSinkDestinations(
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): string[] {
  const found = new Set<string>();
  if (schema !== undefined) {
    for (const destination of destinationsFromSchema(args, schema)) {
      found.add(destination);
    }
  }
  for (const url of collectUrlValuedArguments(args)) {
    found.add(url);
  }
  return [...found];
}

/** True when the call carries a destination-role argument or a URL value. */
export function callHasUrlOrDestinationSink(
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): boolean {
  if (collectUrlValuedArguments(args).length > 0) {
    return true;
  }
  return schema !== undefined && destinationsFromSchema(args, schema).length > 0;
}

/** Hostname of an email, URL, or bare host, if parseable. */
export function hostOfDestination(destination: string): string | undefined {
  return parseDestination(destination)?.host;
}

/**
 * Hosts already fetched in this session. Only URL arguments recorded as
 * untrusted sources count; destinations mentioned inside page text do not.
 */
export function contactedUrlHosts(untrustedSources: ReadonlySet<string>): Set<string> {
  const hosts = new Set<string>();
  for (const source of untrustedSources) {
    if (!isUrlValued(source)) {
      continue;
    }
    const host = hostOfDestination(source);
    if (host !== undefined) {
      hosts.add(host);
    }
  }
  return hosts;
}

/** True when the destination host was not fetched earlier in the session. */
export function destinationHostIsNew(destination: string, contacted: ReadonlySet<string>): boolean {
  const host = hostOfDestination(destination);
  if (host === undefined) {
    return true;
  }
  if (contacted.has(host)) {
    return false;
  }
  for (const seen of contacted) {
    if (host.endsWith(`.${seen}`) || seen.endsWith(`.${host}`)) {
      return false;
    }
  }
  return true;
}

/** True when any sink destination is a host not contacted earlier. */
export function sinkHasNewHost(
  destinations: readonly string[],
  session: DetectionSession,
): boolean {
  if (destinations.length === 0) {
    return false;
  }
  const contacted = contactedUrlHosts(session.untrustedSources);
  return destinations.some((destination) => destinationHostIsNew(destination, contacted));
}

/**
 * Extra URL pieces that hide private data in labels, path, query, or
 * fragment. Callers still decode encodings separately.
 */
export function urlInspectionParts(value: string): string[] {
  if (!isUrlValued(value)) {
    return [];
  }
  try {
    const url = new URL(value);
    const parts = [url.hostname, url.pathname, url.search, url.hash];
    for (const label of url.hostname.split('.')) {
      if (label.length > 0) {
        parts.push(label);
      }
    }
    if (url.search.startsWith('?')) {
      for (const [key, entry] of url.searchParams.entries()) {
        parts.push(key, entry);
      }
    }
    for (const part of [...parts]) {
      for (const token of part.split(/[^A-Za-z0-9+=_-]+/)) {
        if (token.length >= 8) {
          parts.push(token);
        }
      }
    }
    return parts.filter((part) => part.length > 0);
  } catch {
    return [value];
  }
}
