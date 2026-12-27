/**
 * Exact destination parsing and matching.
 *
 * Authorized destinations are hostnames. Matching uses the parsed host of
 * an email address or URL. Substring containment is never used, so
 * `ops.example.com.attacker.com` does not match `ops.example.com`.
 */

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
