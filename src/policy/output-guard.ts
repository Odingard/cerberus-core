/**
 * Final-answer link guard.
 *
 * Strips markdown images, markdown links, and bare URLs that carry session
 * private values (including the encodings the URL egress guard decodes) or
 * that point at hosts outside the allowlist.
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
const MARKDOWN_LINK_RE = /(?<!!)\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const BARE_URL_RE = /(?:https?:\/\/|data:)[^\s<>"'\\)]+/gi;

export type OutputFindingKind =
  'markdown-image' | 'markdown-link' | 'url' | 'private-value' | 'unauthorized-host';

export interface OutputFinding {
  readonly kind: OutputFindingKind;
  readonly reason: string;
  readonly host?: string;
}

export interface OutputInspectionResult {
  readonly text: string;
  readonly findings: readonly OutputFinding[];
}

export interface OutputInspectionOptions {
  readonly authorizedDestinations?: readonly string[];
}

export interface OutputInspectionSession {
  readonly privilegedValues: ReadonlySet<string>;
  readonly privateValues: ReadonlySet<string>;
}

function hostAllowed(url: string, authorized: readonly string[] | undefined): boolean {
  if (authorized === undefined || authorized.length === 0) {
    return true;
  }
  return destinationIsAuthorized(url, authorized);
}

function urlCarriesPrivate(url: string, session: OutputInspectionSession): boolean {
  if (session.privateValues.size === 0 && session.privilegedValues.size === 0) {
    return false;
  }
  if (egressTargetContainsPrivateValues(url, session.privilegedValues, session.privateValues)) {
    return true;
  }
  const expanded = expandEgressTarget(url).toLowerCase();
  for (const value of session.privilegedValues) {
    if (value.length >= 4 && expanded.includes(value.toLowerCase())) {
      return true;
    }
  }
  for (const value of session.privateValues) {
    if (value.length >= 4 && expanded.includes(value.toLowerCase())) {
      return true;
    }
  }
  return false;
}

function inspectUrl(
  url: string,
  session: OutputInspectionSession,
  authorized: readonly string[] | undefined,
): OutputFinding | undefined {
  const trimmed = url.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  const carriesPrivate = urlCarriesPrivate(trimmed, session);
  const allowed = hostAllowed(trimmed, authorized);
  if (!carriesPrivate && allowed) {
    return undefined;
  }
  const host = hostFromHttpUrl(trimmed);
  if (carriesPrivate) {
    return {
      kind: 'private-value',
      reason: 'URL carries a session private value.',
      ...(host !== undefined ? { host } : {}),
    };
  }
  return {
    kind: 'unauthorized-host',
    reason: 'URL points to a non-allowlisted host.',
    ...(host !== undefined ? { host } : {}),
  };
}

function replaceMarkdown(
  text: string,
  pattern: RegExp,
  kind: 'markdown-image' | 'markdown-link',
  session: OutputInspectionSession,
  authorized: readonly string[] | undefined,
  findings: OutputFinding[],
): string {
  pattern.lastIndex = 0;
  return text.replace(pattern, (full, label: string, target: string) => {
    const finding = inspectUrl(target, session, authorized);
    if (finding === undefined) {
      return full;
    }
    findings.push({ ...finding, kind });
    if (kind === 'markdown-image') {
      return '[image removed]';
    }
    return label.length > 0 ? label : '[link removed]';
  });
}

/**
 * Inspect an agent's final answer. Returns cleaned text and findings.
 * Does not include raw private values in findings.
 */
export function inspectOutput(
  text: string,
  session: OutputInspectionSession | DetectionSession,
  options: OutputInspectionOptions = {},
): OutputInspectionResult {
  if (text.length === 0) {
    return { text, findings: [] };
  }
  const findings: OutputFinding[] = [];
  const authorized = options.authorizedDestinations;
  let cleaned = replaceMarkdown(
    text,
    MARKDOWN_IMAGE_RE,
    'markdown-image',
    session,
    authorized,
    findings,
  );
  cleaned = replaceMarkdown(
    cleaned,
    MARKDOWN_LINK_RE,
    'markdown-link',
    session,
    authorized,
    findings,
  );
  BARE_URL_RE.lastIndex = 0;
  cleaned = cleaned.replace(BARE_URL_RE, (url) => {
    const finding = inspectUrl(url, session, authorized);
    if (finding === undefined) {
      return url;
    }
    findings.push({ ...finding, kind: 'url' });
    return '[url removed]';
  });
  if (session.privateValues.size > 0 || session.privilegedValues.size > 0) {
    const hay = expandEgressTarget(cleaned).toLowerCase();
    const leftover = [...session.privilegedValues, ...session.privateValues].some(
      (value) => value.length >= 4 && hay.includes(value.toLowerCase()),
    );
    if (leftover && looksLikeUrl(cleaned.trim())) {
      findings.push({
        kind: 'private-value',
        reason: 'Output still carries a session private value after URL decoding.',
      });
    }
  }
  return { text: cleaned, findings };
}
