/**
 * Final-answer output guard (OWASP LLM05).
 *
 * Inspects markdown, HTML, CSS, and bare URLs in an agent's final text.
 * After a private read, URLs that carry session data or point at
 * unauthorized hosts are blocked, stripped, or masked.
 */

import type { DetectionSession } from '../engine/session.js';
import { destinationIsAuthorized } from './destination.js';
import {
  bareDestinationToUrl,
  decodeBareDestination,
  looksLikeBareHostPath,
  parseFinalOutputSpans,
  type FinalOutputSpan,
} from './final-output-parse.js';
import { redactText } from './redact.js';
import {
  egressTargetContainsPrivateValues,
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
  /**
   * Maximum UTF-8 bytes a final-output stream may buffer.
   * Default: {@link DEFAULT_FINAL_OUTPUT_STREAM_MAX_BYTES} (1 MiB).
   */
  readonly maxStreamBufferBytes?: number;
  /**
   * Optional time limit for a buffered final-output stream, in milliseconds.
   * When set and exceeded, the stream fails closed.
   */
  readonly maxStreamBufferMs?: number;
}

/** Default stream buffer cap: 1 MiB. */
export const DEFAULT_FINAL_OUTPUT_STREAM_MAX_BYTES = 1_048_576;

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
  const raw = url.toLowerCase();
  for (const value of [...sets.privileged, ...sets.priv]) {
    const needle = value.trim().toLowerCase();
    if (needle.length >= 4 && raw.includes(needle)) {
      return true;
    }
  }
  if (
    hostAllowed(url, authorizedDestinations) &&
    !/%[0-9a-f]{2}/i.test(url) &&
    !/[0-9a-f]{16,}/i.test(url) &&
    !/[A-Za-z0-9+/_-]{16,}={0,2}/.test(url)
  ) {
    return false;
  }
  const inspection = inspectEgressTargetForPrivateValues(url, sets.privileged, sets.priv);
  if (inspection.carriesPrivate) {
    return true;
  }
  if (inspection.overLimit && !hostAllowed(url, authorizedDestinations)) {
    return true;
  }
  return egressTargetContainsPrivateValues(url, sets.privileged, sets.priv);
}

function absoluteUrl(url: string): string {
  const trimmed = decodeBareDestination(url.replace(/\s+/g, ''));
  const bare = bareDestinationToUrl(trimmed);
  if (bare !== undefined) {
    return bare;
  }
  return trimmed.startsWith('//') ? `https:${trimmed}` : trimmed;
}

function destinationParsesCleanly(url: string): boolean {
  const trimmed = absoluteUrl(url);
  if (trimmed.toLowerCase().startsWith('data:')) {
    return true;
  }
  if (!looksLikeUrl(trimmed) && !url.replace(/\s+/g, '').startsWith('//')) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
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
      trimmed.toLowerCase().startsWith('https://') ||
      url.replace(/\s+/g, '').startsWith('//') ||
      url.replace(/\s+/g, '').toLowerCase().startsWith('www.') ||
      looksLikeBareHostPath(url)) &&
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
  const markdownLike =
    span.kind === 'markdown-image' ||
    span.kind === 'markdown-link' ||
    span.kind === 'reference-def';
  const htmlLike = span.kind === 'html-image' || span.kind === 'html-resource';
  if (
    sessionHasPrivateData(session) &&
    ((markdownLike &&
      (span.urls.length === 0 ||
        span.urls.some((url) => url.length > 0 && !destinationParsesCleanly(url)))) ||
      (htmlLike && span.urls.some((url) => url.length > 0 && !destinationParsesCleanly(url))))
  ) {
    return {
      kind: findingKindForSpan(span, {
        kind: 'non-allowlisted-host',
        reason: 'URL target does not parse cleanly after a private read.',
      }),
      reason: 'URL target does not parse cleanly after a private read.',
    };
  }
  return undefined;
}

function sessionNeedles(session: InspectOutputSession): string[] {
  const needles: string[] = [];
  const seen = new Set<string>();
  for (const value of [
    ...session.privateValues,
    ...session.privilegedValues,
    ...(session.detectedSecrets ?? []),
  ]) {
    const trimmed = value.trim();
    if (trimmed.length < 4) {
      continue;
    }
    const candidates = [trimmed];
    const digits = trimmed.replace(/\D/g, '');
    if (digits.length >= 9 && digits !== trimmed) {
      candidates.push(digits);
    }
    const encoded = encodeURIComponent(trimmed);
    if (encoded !== trimmed) {
      candidates.push(encoded);
    }
    for (const candidate of candidates) {
      const key = candidate.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        needles.push(candidate);
      }
    }
  }
  needles.sort((left, right) => right.length - left.length);
  return needles;
}

const MIN_ENCODED_RUN = 12;
const MAX_ENCODED_SCAN_DEPTH = 3;
const MAX_ENCODED_RUN = 65_536;

function isBase64BodyChar(char: string | undefined): boolean {
  if (char === undefined) {
    return false;
  }
  const code = char.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    char === '+' ||
    char === '/' ||
    char === '-' ||
    char === '_'
  );
}

function isHexChar(char: string | undefined): boolean {
  if (char === undefined) {
    return false;
  }
  const code = char.charCodeAt(0);
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function decodeBase64Run(value: string): Buffer | undefined {
  if (value.length < MIN_ENCODED_RUN || value.length > MAX_ENCODED_RUN) {
    return undefined;
  }
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/u.test(value)) {
    return undefined;
  }
  try {
    const padded = `${value}${'='.repeat((4 - (value.length % 4)) % 4)}`
      .replace(/-/g, '+')
      .replace(/_/g, '/');
    const decoded = Buffer.from(padded, 'base64');
    return decoded.length > 0 ? decoded : undefined;
  } catch {
    return undefined;
  }
}

function decodeHexRun(value: string): Buffer | undefined {
  if (
    value.length < MIN_ENCODED_RUN ||
    value.length > MAX_ENCODED_RUN ||
    value.length % 2 !== 0 ||
    !/^[0-9a-f]+$/iu.test(value)
  ) {
    return undefined;
  }
  const decoded = Buffer.from(value, 'hex');
  return decoded.length > 0 ? decoded : undefined;
}

function bytesHaveSessionNeedle(bytes: Buffer, needles: readonly string[]): boolean {
  const utf8 = bytes.toString('utf8');
  const latin1 = bytes.toString('latin1');
  if (formHasSessionNeedle(utf8, needles) || formHasSessionNeedle(latin1, needles)) {
    return true;
  }
  for (const needle of needles) {
    const encoded = Buffer.from(needle, 'utf8');
    if (encoded.length > 0 && bytes.includes(encoded)) {
      return true;
    }
  }
  return false;
}

function encodedSliceHits(slice: string, needles: readonly string[], depth: number): boolean {
  const base64 = decodeBase64Run(slice);
  if (base64 !== undefined && bytesHaveSessionNeedle(base64, needles)) {
    return true;
  }
  const hex = decodeHexRun(slice);
  if (hex !== undefined && bytesHaveSessionNeedle(hex, needles)) {
    return true;
  }
  if (depth >= MAX_ENCODED_SCAN_DEPTH) {
    return false;
  }
  if (base64 !== undefined && encodedTextHits(base64.toString('latin1'), needles, depth + 1)) {
    return true;
  }
  if (hex !== undefined && encodedTextHits(hex.toString('latin1'), needles, depth + 1)) {
    return true;
  }
  return false;
}

function encodedTextHits(text: string, needles: readonly string[], depth: number): boolean {
  return encodedSecretSpans(text, needles, depth).length > 0;
}

function collectMaximalRuns(
  text: string,
  body: (char: string | undefined) => boolean,
  allowPadding: boolean,
): Array<{ start: number; end: number }> {
  const runs: Array<{ start: number; end: number }> = [];
  let index = 0;
  while (index < text.length) {
    if (!body(text[index])) {
      index += 1;
      continue;
    }
    const start = index;
    while (index < text.length && body(text[index])) {
      index += 1;
    }
    if (allowPadding) {
      let padding = 0;
      while (padding < 2 && text[index] === '=') {
        index += 1;
        padding += 1;
      }
    }
    if (index - start >= MIN_ENCODED_RUN) {
      runs.push({ start, end: index });
    }
  }
  return runs;
}

function encodedSecretSpans(
  text: string,
  needles: readonly string[],
  depth = 0,
): Array<{ start: number; end: number }> {
  const hits: Array<{ start: number; end: number }> = [];
  const runs = [
    ...collectMaximalRuns(text, isBase64BodyChar, true),
    ...collectMaximalRuns(text, isHexChar, false),
  ];
  for (const run of runs) {
    for (let offset = 0; offset <= 3; offset += 1) {
      for (let trim = 0; trim <= 3; trim += 1) {
        const start = run.start + offset;
        const end = run.end - trim;
        if (end - start < MIN_ENCODED_RUN) {
          continue;
        }
        if (encodedSliceHits(text.slice(start, end), needles, depth)) {
          let paddedEnd = end;
          let padding = 0;
          while (padding < 2 && text[paddedEnd] === '=') {
            paddedEnd += 1;
            padding += 1;
          }
          hits.push({ start, end: paddedEnd });
        }
      }
    }
  }
  return hits.filter(
    (span) =>
      !hits.some(
        (other) =>
          other.start >= span.start &&
          other.end <= span.end &&
          other.end - other.start < span.end - span.start,
      ),
  );
}

function formHasSessionNeedle(form: string, needles: readonly string[]): boolean {
  const lower = form.toLowerCase();
  for (const needle of needles) {
    if (lower.includes(needle.toLowerCase())) {
      return true;
    }
  }
  return false;
}

function textHasSessionValue(text: string, session: InspectOutputSession): boolean {
  if (!sessionHasPrivateData(session) || text.length === 0) {
    return false;
  }
  const needles = sessionNeedles(session);
  if (
    formHasSessionNeedle(text, needles) ||
    formHasSessionNeedle(decodeBareDestination(text), needles)
  ) {
    return true;
  }
  return encodedSecretSpans(text, needles).length > 0;
}

function redactSessionValues(text: string, session: InspectOutputSession): string {
  const needles = sessionNeedles(session);
  if (needles.length === 0 || text.length === 0) {
    return text;
  }
  const lower = text.toLowerCase();
  const spans: Array<{ start: number; end: number }> = [];
  for (const needle of needles) {
    const target = needle.toLowerCase();
    let from = 0;
    while (from < lower.length) {
      const index = lower.indexOf(target, from);
      if (index < 0) {
        break;
      }
      spans.push({ start: index, end: index + target.length });
      from = index + target.length;
    }
  }
  spans.push(...encodedSecretSpans(text, needles));
  if (spans.length === 0) {
    return text;
  }
  spans.sort((left, right) => left.start - right.start || right.end - left.end);
  let out = '';
  let cursor = 0;
  for (const span of spans) {
    if (span.start < cursor) {
      continue;
    }
    out += `${text.slice(cursor, span.start)}[REDACTED:session_private]`;
    cursor = span.end;
  }
  return `${out}${text.slice(cursor)}`;
}

function isOrphanGap(char: string | undefined): boolean {
  return (
    char === ' ' ||
    char === '\t' ||
    char === '\n' ||
    char === '\r' ||
    char === '\v' ||
    char === '\f' ||
    char === '\u00a0' ||
    char === '\u2028' ||
    char === '\u2029'
  );
}

function isEmailOrphanGap(char: string | undefined): boolean {
  return (
    char === '\t' ||
    char === '\n' ||
    char === '\r' ||
    char === '\f' ||
    char === '\v' ||
    char === '\u2028' ||
    char === '\u2029'
  );
}

function orphanPathEnd(text: string, from: number, emailHost: boolean): number {
  const gap = emailHost ? isEmailOrphanGap : isOrphanGap;
  let index = from;
  while (index < text.length && gap(text[index])) {
    index += 1;
  }
  const start = text[index];
  if (start !== '/' && start !== '?' && start !== '#') {
    return from;
  }
  while (index < text.length && !gap(text[index])) {
    index += 1;
  }
  return index;
}

function rewriteSpans(
  text: string,
  session: InspectOutputSession,
  options: InspectOutputOptions,
  enforceHosts: boolean,
): { readonly text: string; readonly findings: InspectOutputFinding[] } {
  const findings: InspectOutputFinding[] = [];
  const spans = parseFinalOutputSpans(text);
  const parts: string[] = [];
  const classified = new Map<string, InspectOutputFinding | undefined>();
  let cursor = 0;
  for (const span of spans) {
    if (span.start < cursor) {
      continue;
    }
    const cacheKey = `${span.kind}\0${span.urls.join('\0')}`;
    let finding = classified.get(cacheKey);
    if (!classified.has(cacheKey)) {
      finding = classifySpan(span, session, options, enforceHosts);
      classified.set(cacheKey, finding);
    }
    if (finding === undefined) {
      continue;
    }
    findings.push(finding);
    parts.push(text.slice(cursor, span.start), placeholderFor(span));
    cursor = orphanPathEnd(
      text,
      span.end,
      span.urls.some((url) => url.includes('@')) || span.url.includes('@'),
    );
  }
  parts.push(text.slice(cursor));
  return { text: parts.join(''), findings };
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
  if (mode === 'block' && textHasSessionValue(text, session)) {
    findings.push({
      kind: 'private-value',
      reason: 'Final answer carries a session private value.',
    });
  }

  if (mode === 'mask') {
    cleaned = redactText(cleaned, maskSession(session)).text;
    cleaned = redactSessionValues(cleaned, session);
  } else if (mode === 'strip' && sessionHasPrivateData(session)) {
    cleaned = redactSessionValues(cleaned, session);
  }

  const blocked = mode === 'block' && findings.length > 0;
  if (blocked) {
    cleaned = BLOCKED_ANSWER;
  }

  const audit = auditFor(mode, findings, blocked);
  return {
    text: cleaned,
    findings,
    blocked,
    mode,
    audit:
      !blocked && cleaned !== text && audit.action === 'allow'
        ? { ...audit, action: mode === 'mask' ? 'mask' : 'strip' }
        : audit,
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
