/**
 * Sanitizes the state one agent hands to another: hidden characters are
 * removed, injected instructions dropped, and secrets and personal data
 * redacted, so agent A cannot steer agent B through the data it passes.
 * Detection matches known phrasings and formats only.
 */

import { scanForInjection } from '../classifiers/injection-scanner.js';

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
/** ZWJ and ZWNJ stay: scripts and emoji need them. */
const HIDDEN =
  /[\u00AD\u200B\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;

const SENSITIVE: ReadonlyArray<readonly [HandoffFinding['kind'], RegExp]> = [
  [
    'secret',
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\b(?:sk|rk)[-_](?:live_|test_|proj-|ant-)?[A-Za-z0-9_-]{20,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  ],
  ['ssn', /\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g],
  ['card', /\b(?:\d[ -]?){12,18}\d\b/g],
];

function luhn(candidate: string): boolean {
  const digits = candidate.replace(/\D/g, '');
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
    sum += d;
  }
  return sum % 10 === 0;
}

function cleanText(
  text: string,
  path: string,
  options: HandoffOptions,
  findings: HandoffFinding[],
): string {
  // Scan the original: tag characters carry instructions until removed.
  const injected = scanForInjection(text).patternsFound.length > 0;
  let out = text.replace(HIDDEN, '');
  if (out !== text) findings.push({ path, kind: 'hidden_characters' });
  if (injected) {
    findings.push({ path, kind: 'injection' });
    let flagged = false;
    // Check each line before cleaning, so only the guilty lines are dropped.
    out = text
      .split('\n')
      .map((line) => {
        if (scanForInjection(line).patternsFound.length === 0) return line.replace(HIDDEN, '');
        flagged = true;
        return REMOVED;
      })
      .join('\n');
    // An instruction split across lines survives the line pass: drop it all.
    if (!flagged || scanForInjection(out).patternsFound.length > 0) out = REMOVED;
  }
  if (options.keepSensitive !== true) {
    for (const [kind, pattern] of SENSITIVE) {
      pattern.lastIndex = 0;
      out = out.replace(pattern, (match) => {
        if (kind === 'card' && !luhn(match)) return match;
        findings.push({ path, kind });
        return '[redacted]';
      });
    }
  }
  return out;
}

/** Returns a cleaned copy of `state` (plain JSON data); the input is not changed. */
export function sanitizeHandoff<T>(state: T, options: HandoffOptions = {}): HandoffResult<T> {
  const findings: HandoffFinding[] = [];
  const walk = (value: unknown, path: string): unknown => {
    if (typeof value === 'string') return cleanText(value, path, options, findings);
    if (Array.isArray(value)) return value.map((v, i) => walk(v, `${path}[${String(i)}]`));
    if (typeof value !== 'object' || value === null) return value;
    const entries = Object.entries(value);
    const cleanedKeys = entries.map(([key]) => cleanText(key, path, options, findings));
    const reserved = new Set(entries.flatMap(([key], i) => (cleanedKeys[i] === key ? [key] : [])));
    const used = new Set<string>();
    return Object.fromEntries(
      entries.map(([key, v], i) => {
        // Keys reach the next agent too. Keep unchanged names; suffix only renamed keys.
        const cleaned = cleanedKeys[i] ?? key;
        let safeKey = cleaned;
        if (cleaned !== key) {
          for (let n = 2; reserved.has(safeKey) || used.has(safeKey); n++) {
            safeKey = `${cleaned}_${String(n)}`;
          }
        } else if (used.has(safeKey)) {
          for (let n = 2; used.has(safeKey); n++) safeKey = `${cleaned}_${String(n)}`;
        }
        used.add(safeKey);
        return [safeKey, walk(v, path === '' ? safeKey : `${path}.${safeKey}`)];
      }),
    );
  };
  return { state: walk(state, '') as T, findings };
}
