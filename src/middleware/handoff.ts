/**
 * Sanitizes the state one agent hands to another: hidden characters are
 * removed, injected instructions dropped, and secrets and personal data
 * redacted, so agent A cannot steer agent B through the data it passes.
 * Detection matches known phrasings and formats only.
 */

import { scanForInjection } from '../classifiers/injection-scanner.js';
import { detectSecrets } from '../classifiers/secrets-detector.js';

export interface HandoffFinding {
  /** Where in the state, e.g. `notes[0].body`. Never the value. */
  readonly path: string;
  readonly kind: 'hidden_characters' | 'injection' | 'secret' | 'ssn' | 'card';
}

export interface HandoffOptions {
  /** Keep secrets and personal data (default: redact them). */
  readonly keepSensitive?: boolean;
}

export interface HandoffResult<T> {
  readonly state: T;
  readonly findings: readonly HandoffFinding[];
}

const REMOVED = '[removed: suspected instruction]';
const REDACTED = '[redacted]';
/** ZWJ and ZWNJ stay: scripts and emoji need them. */
const HIDDEN =
  /[\u00AD\u200B\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

const EXTRA_SECRETS =
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\b(?:sk|rk)[-_](?:live_|test_|proj-|ant-)?[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}/g;
const SSN = /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g;
const CARD = /\b(?:\d[ -]?){12,18}\d\b/g;

function luhn(candidate: string): boolean {
  const digits = candidate.replace(/\D/g, '');
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

function redactSecrets(text: string, path: string, findings: HandoffFinding[]): string {
  let out = text;
  const secrets = detectSecrets(out);
  for (const values of secrets.values()) {
    for (const value of values) {
      if (value.length === 0 || !out.includes(value)) continue;
      out = out.split(value).join(REDACTED);
      findings.push({ path, kind: 'secret' });
    }
  }
  EXTRA_SECRETS.lastIndex = 0;
  out = out.replace(EXTRA_SECRETS, () => {
    findings.push({ path, kind: 'secret' });
    return REDACTED;
  });
  return out;
}

function cleanText(
  text: string,
  path: string,
  options: HandoffOptions,
  findings: HandoffFinding[],
): string {
  // Scan the original: tag characters carry instructions until removed.
  const injected = scanForInjection(text).patternsFound.length > 0;
  HIDDEN.lastIndex = 0;
  let out = text.replace(HIDDEN, '');
  if (out !== text) findings.push({ path, kind: 'hidden_characters' });
  if (injected) {
    findings.push({ path, kind: 'injection' });
    let flagged = false;
    // Check each line before cleaning, so only the guilty lines are dropped.
    out = text
      .split('\n')
      .map((line) => {
        if (scanForInjection(line).patternsFound.length === 0) {
          HIDDEN.lastIndex = 0;
          return line.replace(HIDDEN, '');
        }
        flagged = true;
        return REMOVED;
      })
      .join('\n');
    // An instruction split across lines survives the line pass: drop it all.
    if (!flagged || scanForInjection(out).patternsFound.length > 0) out = REMOVED;
  }
  if (options.keepSensitive !== true) {
    out = redactSecrets(out, path, findings);
    SSN.lastIndex = 0;
    out = out.replace(SSN, () => {
      findings.push({ path, kind: 'ssn' });
      return REDACTED;
    });
    CARD.lastIndex = 0;
    out = out.replace(CARD, (match) => {
      if (!luhn(match)) return match;
      findings.push({ path, kind: 'card' });
      return REDACTED;
    });
  }
  return out;
}

function assignCleanEntry(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

/** Returns a cleaned copy of `state` (plain JSON data); the input is not changed. */
export function sanitizeHandoff<T>(state: T, options: HandoffOptions = {}): HandoffResult<T> {
  const findings: HandoffFinding[] = [];
  const walk = (value: unknown, path: string): unknown => {
    if (typeof value === 'string') return cleanText(value, path, options, findings);
    if (Array.isArray(value)) return value.map((entry, i) => walk(entry, `${path}[${String(i)}]`));
    if (typeof value !== 'object' || value === null) return value;
    const used = new Set<string>();
    const cleaned: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value)) {
      // Keys reach the next agent too. Cleaned keys may collide: keep every entry.
      const cleanedKey = cleanText(key, path, options, findings);
      let safeKey = cleanedKey;
      for (let n = 2; used.has(safeKey); n++) safeKey = `${cleanedKey}_${String(n)}`;
      used.add(safeKey);
      assignCleanEntry(cleaned, safeKey, walk(entry, path === '' ? safeKey : `${path}.${safeKey}`));
    }
    return cleaned;
  };
  return { state: walk(state, '') as T, findings };
}
