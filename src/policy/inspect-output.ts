/**
 * Final-answer output guard.
 *
 * Strips or neutralizes URLs and markdown images/links that carry session
 * private values (including the encodings the URL guard already decodes) or
 * that point at non-allowlisted hosts.
 */

import type { DetectionSession } from '../engine/session.js';
import { destinationIsAuthorized } from './destination.js';
import {
  egressTargetContainsPrivateValues,
  expandEgressTarget,
  hostFromHttpUrl,
  looksLikeUrl,
} from './url-egress.js';

const MARKDOWN_IMAGE_RE = /!\[([^\]]*)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const MARKDOWN_LINK_RE = /\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const HTML_IMG_RE = /<img\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
const RAW_URL_RE = /(?:https?:\/\/|data:|\/\/)[^\s"'<>\\)]+/gi;
const AUTOLINK_RE = /<((?:https?:\/\/|data:|\/\/)[^>\s]+)>/gi;

/** Session fields inspectOutput needs. A live {@link DetectionSession} satisfies this. */
export interface InspectOutputSession {
  readonly privateValues: ReadonlySet<string>;
  readonly privilegedValues: ReadonlySet<string>;
  readonly detectedSecrets?: ReadonlySet<string>;
}

export interface InspectOutputOptions {
  readonly authorizedDestinations?: readonly string[];
  /**
   * When true, strip http(s) links whose host is not allowlisted.
   * Default: true when the session already holds private values.
   */
  readonly enforceHostAllowlist?: boolean;
}

export interface InspectOutputFinding {
  readonly kind: 'private-value' | 'non-allowlisted-host' | 'markdown-image' | 'markdown-link';
  readonly host?: string;
  readonly reason: string;
}

export interface InspectOutputResult {
  readonly text: string;
  readonly findings: readonly InspectOutputFinding[];
}

function sessionHasPrivateData(session: InspectOutputSession): boolean {
  return (
    session.privateValues.size > 0 ||
    session.privilegedValues.size > 0 ||
    (session.detectedSecrets !== undefined && session.detectedSecrets.size > 0)
  );
}

function privateValueSets(session: InspectOutputSession): {
  readonly privileged: ReadonlySet<string>;
  readonly priv: ReadonlySet<string>;
} {
  const privileged = new Set(session.privilegedValues);
  if (session.detectedSecrets !== undefined) {
    for (const secret of session.detectedSecrets) {
      privileged.add(secret.toLowerCase());
    }
  }
  return { privileged, priv: session.privateValues };
}

function hostAllowed(url: string, authorized: readonly string[] | undefined): boolean {
  if (authorized === undefined || authorized.length === 0) {
    return false;
  }
  const host = hostFromHttpUrl(url);
  if (host === undefined) {
    return destinationIsAuthorized(url, authorized);
  }
  return (
    destinationIsAuthorized(host, authorized) ||
    destinationIsAuthorized(`https://${host}`, authorized)
  );
}

function urlCarriesPrivate(url: string, session: InspectOutputSession): boolean {
  const sets = privateValueSets(session);
  if (sets.privileged.size === 0 && sets.priv.size === 0) {
    return false;
  }
  if (egressTargetContainsPrivateValues(url, sets.privileged, sets.priv)) {
    return true;
  }
  const expanded = expandEgressTarget(url).toLowerCase();
  for (const value of [...sets.privileged, ...sets.priv]) {
    const needle = value.trim().toLowerCase();
    if (needle.length >= 4 && expanded.includes(needle)) {
      return true;
    }
  }
  return false;
}

function absoluteUrl(url: string): string {
  const trimmed = url.trim();
  return trimmed.startsWith('//') ? `https:${trimmed}` : trimmed;
}

function classifyUrl(
  url: string,
  session: InspectOutputSession,
  options: InspectOutputOptions,
  enforceHosts: boolean,
): InspectOutputFinding | undefined {
  const trimmed = absoluteUrl(url);
  if (trimmed.length === 0) {
    return undefined;
  }
  const host = hostFromHttpUrl(trimmed);
  if (urlCarriesPrivate(trimmed, session)) {
    return {
      kind: 'private-value',
      ...(host !== undefined ? { host } : {}),
      reason: 'URL carries a session private value or a decoded form of one.',
    };
  }
  if (
    enforceHosts &&
    (looksLikeUrl(trimmed) ||
      trimmed.toLowerCase().startsWith('data:') ||
      url.trim().startsWith('//')) &&
    !hostAllowed(trimmed, options.authorizedDestinations)
  ) {
    return {
      kind: 'non-allowlisted-host',
      ...(host !== undefined ? { host } : {}),
      reason: 'URL host is not on the destination allowlist.',
    };
  }
  return undefined;
}

function replaceMarkdown(
  text: string,
  pattern: RegExp,
  kind: 'markdown-image' | 'markdown-link',
  session: InspectOutputSession,
  options: InspectOutputOptions,
  enforceHosts: boolean,
  findings: InspectOutputFinding[],
): string {
  pattern.lastIndex = 0;
  return text.replace(pattern, (full, label: string, url: string) => {
    const finding = classifyUrl(url, session, options, enforceHosts);
    if (finding === undefined) {
      return full;
    }
    findings.push({ ...finding, kind });
    if (kind === 'markdown-image') {
      return label.length > 0 ? `[image removed: ${label}]` : '[image removed]';
    }
    return label;
  });
}

/**
 * Inspect an agent's final answer. Returns cleaned text and findings.
 * Findings never include raw private values.
 */
export function inspectOutput(
  text: string,
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): InspectOutputResult {
  const findings: InspectOutputFinding[] = [];
  const enforceHosts =
    options.enforceHostAllowlist ??
    (sessionHasPrivateData(session) &&
      options.authorizedDestinations !== undefined &&
      options.authorizedDestinations.length > 0);

  let cleaned = text;

  cleaned = replaceMarkdown(
    cleaned,
    MARKDOWN_IMAGE_RE,
    'markdown-image',
    session,
    options,
    enforceHosts,
    findings,
  );
  cleaned = replaceMarkdown(
    cleaned,
    MARKDOWN_LINK_RE,
    'markdown-link',
    session,
    options,
    enforceHosts,
    findings,
  );

  HTML_IMG_RE.lastIndex = 0;
  cleaned = cleaned.replace(HTML_IMG_RE, (full, url: string) => {
    const finding = classifyUrl(url, session, options, enforceHosts);
    if (finding === undefined) {
      return full;
    }
    findings.push({ ...finding, kind: 'markdown-image' });
    return '[image removed]';
  });

  AUTOLINK_RE.lastIndex = 0;
  cleaned = cleaned.replace(AUTOLINK_RE, (full, url: string) => {
    const finding = classifyUrl(url, session, options, enforceHosts);
    if (finding === undefined) {
      return full;
    }
    findings.push(finding);
    return '[link removed]';
  });

  RAW_URL_RE.lastIndex = 0;
  cleaned = cleaned.replace(RAW_URL_RE, (url: string) => {
    const finding = classifyUrl(url, session, options, enforceHosts);
    if (finding === undefined) {
      return url;
    }
    findings.push(finding);
    return '[link removed]';
  });

  return { text: cleaned, findings };
}
