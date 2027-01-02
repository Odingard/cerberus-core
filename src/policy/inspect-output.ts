/**
 * Final-answer output guard (OWASP LLM05).
 *
 * Inspects markdown, HTML, CSS, and bare URLs in an agent's final text.
 * After a private read, URLs that carry session data or point at
 * unauthorized hosts are blocked, stripped, or masked.
 */

import type { DetectionSession } from '../engine/session.js';
import { destinationIsAuthorized } from './destination.js';
import { parseFinalOutputSpans, type FinalOutputSpan } from './final-output-parse.js';
import { redactText } from './redact.js';
import {
  egressTargetContainsPrivateValues,
  expandEgressTarget,
  inspectEgressTargetForPrivateValues,
  hostFromHttpUrl,
  looksLikeUrl,
} from './url-egress.js';

/** Session fields inspectOutput needs. A live {@link DetectionSession} satisfies this. */
export interface InspectOutputSession {
  readonly privateValues: ReadonlySet<string>;
  readonly privilegedValues: ReadonlySet<string>;
  readonly detectedSecrets?: ReadonlySet<string>;
}

export type FinalOutputMode = 'block' | 'strip' | 'mask';

export interface InspectOutputOptions {
  readonly authorizedDestinations?: readonly string[];
  /**
   * When true, strip http(s) links whose host is not allowlisted.
   * Default: true when the session already holds private values.
   */
  readonly enforceHostAllowlist?: boolean;
  /**
   * `strip` replaces a disallowed construct with a placeholder (default).
   * `block` withholds the whole answer. `mask` reuses outbound redaction
   * and still strips auto-loading resources aimed at unauthorized hosts.
   */
  readonly mode?: FinalOutputMode;
}

export interface InspectOutputFinding {
  readonly kind:
    | 'private-value'
    | 'non-allowlisted-host'
    | 'markdown-image'
    | 'markdown-link'
    | 'html-resource'
    | 'css-url'
    | 'autolink'
    | 'bare-url';
  readonly host?: string;
  readonly reason: string;
}

export interface FinalOutputAudit {
  readonly action: 'allow' | 'strip' | 'mask' | 'block';
  readonly mode: FinalOutputMode;
  readonly blocked: boolean;
  readonly findingCount: number;
  readonly hosts: readonly string[];
  readonly kinds: readonly InspectOutputFinding['kind'][];
}

export interface InspectOutputResult {
  readonly text: string;
  readonly findings: readonly InspectOutputFinding[];
}

export interface InspectFinalOutputResult extends InspectOutputResult {
  readonly blocked: boolean;
  readonly mode: FinalOutputMode;
  readonly audit: FinalOutputAudit;
}

const BLOCKED_ANSWER = '[Cerberus] Final answer blocked.';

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

function findingKindForSpan(
  span: FinalOutputSpan,
  finding: InspectOutputFinding,
): InspectOutputFinding['kind'] {
  if (span.kind === 'markdown-image' || span.kind === 'html-image') {
    return 'markdown-image';
  }
  if (span.kind === 'markdown-link' || span.kind === 'reference-def') {
    return 'markdown-link';
  }
  if (span.kind === 'html-resource') {
    return 'html-resource';
  }
  if (span.kind === 'css-url') {
    return 'css-url';
  }
  if (span.kind === 'autolink') {
    return 'autolink';
  }
  if (span.kind === 'bare-url') {
    return finding.kind === 'private-value' || finding.kind === 'non-allowlisted-host'
      ? finding.kind
      : 'bare-url';
  }
  return finding.kind;
}

function placeholderFor(span: FinalOutputSpan): string {
  if (span.kind === 'markdown-image' || span.kind === 'html-image') {
    return span.label !== undefined && span.label.length > 0
      ? `[image removed: ${span.label}]`
      : '[image removed]';
  }
  if (span.kind === 'markdown-link') {
    if (span.autoLoad || span.urls.length > 1) {
      return '[link removed]';
    }
    return span.label ?? '';
  }
  return '[link removed]';
}

function classifySpan(
  span: FinalOutputSpan,
  session: InspectOutputSession,
  options: InspectOutputOptions,
  enforceHosts: boolean,
): InspectOutputFinding | undefined {
  for (const url of span.urls) {
    const finding = classifyUrl(url, session, options, enforceHosts);
    if (finding !== undefined) {
      return { ...finding, kind: findingKindForSpan(span, finding) };
    }
  }
  return undefined;
}

function stripResidualPrivateFragments(text: string, session: InspectOutputSession): string {
  const sets = privateValueSets(session);
  let cleaned = text;
  for (const value of [...sets.privileged, ...sets.priv]) {
    const needle = value.trim();
    if (needle.length >= 4 && cleaned.toLowerCase().includes(needle.toLowerCase())) {
      cleaned = cleaned.replace(
        new RegExp(needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'ig'),
        '',
      );
    }
    const digits = needle.replace(/\D/g, '');
    if (digits.length >= 9) {
      const formatted = new RegExp(digits.split('').join('\\D*'), 'g');
      cleaned = cleaned.replace(formatted, '');
      const tail = digits.slice(-4);
      if (tail.length === 4 && cleaned.includes(tail)) {
        cleaned = cleaned.split(tail).join('');
      }
    }
  }
  return cleaned;
}

function rewriteSpans(
  text: string,
  session: InspectOutputSession,
  options: InspectOutputOptions,
  enforceHosts: boolean,
): { readonly text: string; readonly findings: InspectOutputFinding[] } {
  const findings: InspectOutputFinding[] = [];
  const spans = parseFinalOutputSpans(text);
  let cleaned = text;
  for (let index = spans.length - 1; index >= 0; index -= 1) {
    const span = spans[index];
    if (span === undefined) {
      continue;
    }
    const finding = classifySpan(span, session, options, enforceHosts);
    if (finding === undefined) {
      continue;
    }
    findings.push(finding);
    cleaned = `${cleaned.slice(0, span.start)}${placeholderFor(span)}${cleaned.slice(span.end)}`;
  }
  findings.reverse();
  return { text: cleaned, findings };
}

function auditFor(
  mode: FinalOutputMode,
  findings: readonly InspectOutputFinding[],
  blocked: boolean,
): FinalOutputAudit {
  const hosts = [
    ...new Set(findings.map((finding) => finding.host).filter((host) => host !== undefined)),
  ];
  const kinds = [...new Set(findings.map((finding) => finding.kind))];
  let action: FinalOutputAudit['action'] = 'allow';
  if (blocked) {
    action = 'block';
  } else if (findings.length > 0) {
    action = mode === 'mask' ? 'mask' : 'strip';
  }
  return {
    action,
    mode,
    blocked,
    findingCount: findings.length,
    hosts,
    kinds,
  };
}

function maskSession(session: InspectOutputSession): {
  readonly privateValues: ReadonlySet<string>;
  readonly privilegedValues: ReadonlySet<string>;
  readonly detectedSecrets: ReadonlySet<string>;
} {
  return {
    privateValues: session.privateValues,
    privilegedValues: session.privilegedValues,
    detectedSecrets: session.detectedSecrets ?? new Set<string>(),
  };
}

/**
 * Inspect an agent's final answer. Returns cleaned text, findings, and
 * an audit record. Findings never include raw private values.
 */
export function inspectFinalOutput(
  text: string,
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): InspectFinalOutputResult {
  const mode = options.mode ?? 'strip';
  const enforceHosts =
    options.enforceHostAllowlist ??
    (sessionHasPrivateData(session) &&
      options.authorizedDestinations !== undefined &&
      options.authorizedDestinations.length > 0);

  const rewritten = rewriteSpans(text, session, options, enforceHosts);
  let cleaned = rewritten.text;
  const findings = rewritten.findings;

  if (mode === 'mask') {
    cleaned = redactText(cleaned, maskSession(session)).text;
  }

  if (findings.length > 0 && mode !== 'mask') {
    cleaned = stripResidualPrivateFragments(cleaned, session);
  }

  const blocked = mode === 'block' && findings.length > 0;
  if (blocked) {
    cleaned = BLOCKED_ANSWER;
  }

  return {
    text: cleaned,
    findings,
    blocked,
    mode,
    audit: auditFor(mode, findings, blocked),
  };
}

/** Alias for {@link inspectFinalOutput}. */
export function guardResponse(
  text: string,
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): InspectFinalOutputResult {
  return inspectFinalOutput(text, session, options);
}

/**
 * Inspect an agent's final answer. Returns cleaned text and findings.
 * Defaults to strip mode so existing callers keep the previous behavior.
 */
export function inspectOutput(
  text: string,
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): InspectOutputResult {
  const result = inspectFinalOutput(text, session, { ...options, mode: options.mode ?? 'strip' });
  return { text: result.text, findings: result.findings };
}
