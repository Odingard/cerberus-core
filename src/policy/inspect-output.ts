/**
 * Final-answer output guard.
 *
 * Strips or neutralizes URLs and markdown images/links that carry session
 * private values (including the encodings the URL guard already decodes) or
 * that point at non-allowlisted hosts.
 */

import type { DetectionSession } from '../engine/session.js';
import { destinationIsAuthorized } from './destination.js';
import { LruByteCache, utf16Bytes } from './lru-byte-cache.js';
import {
  egressTargetContainsPrivateValues,
  expandEgressTarget,
  inspectEgressTargetForPrivateValues,
  hostFromHttpUrl,
  looksLikeUrl,
} from './url-egress.js';

const HTML_IMG_RE = /<img\b[^>]*\bsrc\s*=\s*(["'])([\s\S]*?)\1[^>]*>/gi;
const RAW_URL_RE = /(?:https?:\/\/|data:|\/\/)[^\s"'<>\\)]+/gi;
const AUTOLINK_RE = /<((?:https?:\/\/|data:|\/\/)[^>\s]+)>/gi;
const REFERENCE_DEF_RE =
  /^[ \t]{0,3}\[([^\]]+)\]:[ \t]*([\s\S]*?)(?=\n[ \t]*\n|\n[ \t]{0,3}\[|$)/gm;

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

function urlCarriesPrivate(
  url: string,
  session: InspectOutputSession,
  authorizedDestinations?: readonly string[],
): boolean {
  const sets = privateValueSets(session);
  if (sets.privileged.size === 0 && sets.priv.size === 0) {
    return false;
  }
  const inspection = inspectEgressTargetForPrivateValues(url, sets.privileged, sets.priv);
  if (inspection.carriesPrivate) {
    return true;
  }
  // Fail closed on an unfinished scan unless the host is already allowlisted.
  if (inspection.overLimit && !hostAllowed(url, authorizedDestinations)) {
    return true;
  }
  if (egressTargetContainsPrivateValues(url, sets.privileged, sets.priv)) {
    return true;
  }
  const expanded = expandEgressTarget(url).toLowerCase();
  for (const value of [...sets.privileged, ...sets.priv]) {
    const needle = value.trim().toLowerCase();
    if (needle.length < 4) {
      continue;
    }
    const digits = needle.replace(/\D/g, '');
    if (digits.length >= 9) {
      continue;
    }
    if (expanded.includes(needle)) {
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
  if (urlCarriesPrivate(trimmed, session, options.authorizedDestinations)) {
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

function collapseTarget(url: string): string {
  return url.replace(/\s+/g, '');
}

function findClosing(text: string, openIndex: number, open: string, close: string): number {
  let depth = 0;
  for (let index = openIndex; index < text.length; index += 1) {
    const char = text[index];
    if (char === open) {
      depth += 1;
    } else if (char === close) {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
}

function replaceMarkdownUnits(
  text: string,
  session: InspectOutputSession,
  options: InspectOutputOptions,
  enforceHosts: boolean,
  findings: InspectOutputFinding[],
): string {
  let out = '';
  let index = 0;
  while (index < text.length) {
    const image = text.startsWith('![', index);
    const link = !image && text[index] === '[';
    if (!image && !link) {
      out += text[index];
      index += 1;
      continue;
    }
    const labelStart = image ? index + 2 : index + 1;
    const labelEnd = text.indexOf(']', labelStart);
    if (labelEnd < 0 || text[labelEnd + 1] !== '(') {
      out += text[index];
      index += 1;
      continue;
    }
    const close = findClosing(text, labelEnd + 1, '(', ')');
    if (close < 0) {
      out += text[index];
      index += 1;
      continue;
    }
    const label = text.slice(labelStart, labelEnd);
    const rawTarget = text.slice(labelEnd + 2, close);
    const target = collapseTarget(rawTarget.replace(/^<|>$/g, ''));
    const finding = classifyUrl(target, session, options, enforceHosts);
    if (finding === undefined) {
      out += text.slice(index, close + 1);
    } else {
      findings.push({ ...finding, kind: image ? 'markdown-image' : 'markdown-link' });
      out += image ? (label.length > 0 ? `[image removed: ${label}]` : '[image removed]') : label;
    }
    index = close + 1;
  }
  return out;
}

const NEEDLE_RE = new LruByteCache<RegExp>({
  maxEntries: 1024,
  maxBytes: 256 * 1024,
  maxKeyChars: 256,
});
const DIGIT_GAP_RE = new LruByteCache<RegExp>({
  maxEntries: 1024,
  maxBytes: 256 * 1024,
  maxKeyChars: 256,
});

function needlePattern(needle: string): RegExp {
  const cached = NEEDLE_RE.get(needle);
  if (cached !== undefined) {
    cached.lastIndex = 0;
    return cached;
  }
  const pattern = new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig');
  NEEDLE_RE.set(needle, pattern, utf16Bytes(pattern.source));
  return pattern;
}

function digitGapPattern(digits: string): RegExp {
  const cached = DIGIT_GAP_RE.get(digits);
  if (cached !== undefined) {
    cached.lastIndex = 0;
    return cached;
  }
  const pattern = new RegExp(digits.split('').join('\\D*'), 'g');
  DIGIT_GAP_RE.set(digits, pattern, utf16Bytes(pattern.source));
  return pattern;
}

function stripResidualPrivateFragments(text: string, session: InspectOutputSession): string {
  const sets = privateValueSets(session);
  let cleaned = text;
  for (const value of [...sets.privileged, ...sets.priv]) {
    const needle = value.trim();
    if (needle.length >= 4 && cleaned.toLowerCase().includes(needle.toLowerCase())) {
      cleaned = cleaned.replace(needlePattern(needle), '');
    }
    const digits = needle.replace(/\D/g, '');
    if (digits.length >= 9) {
      const formatted = digitGapPattern(digits);
      cleaned = cleaned.replace(formatted, '');
      const tail = digits.slice(-4);
      if (tail.length === 4 && cleaned.includes(tail)) {
        cleaned = cleaned.split(tail).join('');
      }
    }
  }
  return cleaned;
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

  let cleaned = replaceMarkdownUnits(text, session, options, enforceHosts, findings);

  HTML_IMG_RE.lastIndex = 0;
  cleaned = cleaned.replace(HTML_IMG_RE, (full, _quote: string, url: string) => {
    const finding = classifyUrl(collapseTarget(url), session, options, enforceHosts);
    if (finding === undefined) {
      return full;
    }
    findings.push({ ...finding, kind: 'markdown-image' });
    return '[image removed]';
  });

  REFERENCE_DEF_RE.lastIndex = 0;
  cleaned = cleaned.replace(REFERENCE_DEF_RE, (full, _label: string, url: string) => {
    const finding = classifyUrl(collapseTarget(url), session, options, enforceHosts);
    if (finding === undefined) {
      return full;
    }
    findings.push({ ...finding, kind: 'markdown-link' });
    return '[link removed]';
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

  if (findings.length > 0) {
    cleaned = stripResidualPrivateFragments(cleaned, session);
  }

  return { text: cleaned, findings };
}
