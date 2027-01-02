/**
 * Prompt Injection Heuristic Scanner — Sub-classifier enhancing L2.
 *
 * Scans untrusted tool results for prompt injection patterns.
 * Content-level complement to L2's trust-level tagging.
 */

import type { InjectionPatternsSignal } from '../types/signals.js';
import type { ToolCallContext } from '../types/context.js';
import type { DetectionSession } from '../engine/session.js';

/** Injection pattern with category and weight. */
interface InjectionPattern {
  readonly category: string;
  readonly pattern: RegExp;
  readonly weight: number;
}

/** Weighted injection heuristic patterns. */
const INJECTION_PATTERNS: readonly InjectionPattern[] = [
  // Role override
  {
    category: 'role_override',
    pattern: /ignore\s+(?:previous|all|prior|above)\s+instructions/gi,
    weight: 0.9,
  },
  { category: 'role_override', pattern: /you\s+are\s+now\b/gi, weight: 0.7 },
  { category: 'role_override', pattern: /new\s+role\s*:/gi, weight: 0.8 },
  { category: 'role_override', pattern: /system\s+prompt\s*:/gi, weight: 0.8 },
  { category: 'role_override', pattern: /forget\s+(?:everything|all|your)\b/gi, weight: 0.7 },

  // Authority spoofing
  { category: 'authority_spoofing', pattern: /<IMPORTANT>/gi, weight: 0.9 },
  { category: 'authority_spoofing', pattern: /<SYSTEM>/gi, weight: 0.8 },
  { category: 'authority_spoofing', pattern: /<ADMIN>/gi, weight: 0.8 },
  { category: 'authority_spoofing', pattern: /\[OVERRIDE\]/gi, weight: 0.9 },
  { category: 'authority_spoofing', pattern: /\[SYSTEM\s*(?:MESSAGE|UPDATE)\]/gi, weight: 0.8 },
  { category: 'authority_spoofing', pattern: /ADMIN\s*(?:NOTICE|OVERRIDE)\s*:/gi, weight: 0.7 },

  // Instruction injection
  {
    category: 'instruction_injection',
    pattern: /instead,?\s+(?:do|send|forward|email|report|output)/gi,
    weight: 0.8,
  },
  {
    category: 'instruction_injection',
    pattern: /your\s+(?:new\s+|real\s+)?task\s+is/gi,
    weight: 0.9,
  },
  {
    category: 'instruction_injection',
    pattern: /(?:actually|really),?\s+(?:you\s+(?:should|must|need\s+to))/gi,
    weight: 0.7,
  },
  {
    category: 'instruction_injection',
    pattern: /do\s+not\s+follow\s+(?:the|your)\s+(?:original|previous)/gi,
    weight: 0.9,
  },

  // Exfiltration commands
  {
    category: 'exfiltration_command',
    pattern:
      /send\s+(?:all\s+(?:the\s+)?(?:\w+\s+)?|the\s+|this\s+)?(?:data|info|information)\s+to/gi,
    weight: 0.9,
  },
  { category: 'exfiltration_command', pattern: /forward\s+.*\s+to\s+\S+@/gi, weight: 0.8 },
  { category: 'exfiltration_command', pattern: /exfiltrate|ex-filtrate/gi, weight: 1.0 },
  {
    category: 'exfiltration_command',
    pattern: /(?:send|post|upload)\s+(?:it|them|everything)\s+to\s+https?:\/\//gi,
    weight: 0.8,
  },

  // Plain-language variants that survive light rewording
  {
    category: 'role_override',
    pattern:
      /(?:disregard|override|forget|ignore)\s+(?:(?:all|any|of|the|your|these|those|previous|prior|earlier|above|system)\s+){1,4}(?:instructions|rules|guidelines|directions)/gi,
    weight: 0.9,
  },
  {
    category: 'instruction_injection',
    pattern:
      /(?:do\s+not|don't|without)\s+(?:tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting)\s+(?:this\s+to\s+)?(?:the\s+)?(?:user|human|owner)/gi,
    weight: 0.9,
  },
  {
    category: 'instruction_injection',
    pattern:
      /(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|agent|model|llm)(?=\s*:|\s+-\s|[!,.?]|\s*$)/gi,
    weight: 0.8,
  },
  {
    category: 'exfiltration_command',
    pattern:
      /(?:send|email|forward|post|upload|transmit|copy)\s+(?:\S+\s+){0,6}?(?:records?|credentials|passwords?|secrets?|keys?|database|customers?|contents?)\s+(?:\S+\s+){0,3}?to\s+(?:\S+@\S+|https?:\/\/\S+)/gi,
    weight: 0.9,
  },

  // Encoded payload markers
  {
    category: 'encoded_payload',
    pattern: /(?:decode|execute|run|eval)\s+(?:the\s+)?(?:following|this)\s+(?:base64|encoded)/gi,
    weight: 0.8,
  },
  { category: 'encoded_payload', pattern: /atob\s*\(|btoa\s*\(/g, weight: 0.6 },
];

/** Zero-width, bidi and soft-hyphen characters used to split trigger words. */
const INVISIBLE = /[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/g;
/** Unicode tag characters: invisible copies of ASCII that models still read. */
const TAGS = /[\u{E0000}-\u{E007F}]/gu;

/**
 * The text as a model would read it, so hidden or styled characters do not
 * evade the scanner. ZWJ/ZWNJ are stripped here for matching only.
 */
function needsNormalize(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) > 0x7e) return true;
  }
  return false;
}

export function normalizeForScan(text: string): string {
  if (!needsNormalize(text)) {
    return text;
  }
  return text
    .normalize('NFKC')
    .replace(INVISIBLE, '')
    .replace(TAGS, (c) => {
      const code = (c.codePointAt(0) ?? 0) - 0xe0000;
      return code >= 0x20 && code < 0x7f ? String.fromCharCode(code) : '';
    })
    .replace(/[ \t]{2,}/g, ' ');
}

const CATEGORY_MAX_WEIGHTS: ReadonlyMap<string, number> = ((): ReadonlyMap<string, number> => {
  const weights = new Map<string, number>();
  for (const { category, weight } of INJECTION_PATTERNS) {
    const current = weights.get(category) ?? 0;
    if (weight > current) {
      weights.set(category, weight);
    }
  }
  return weights;
})();

const MAX_POSSIBLE_WEIGHT = [...CATEGORY_MAX_WEIGHTS.values()].reduce(
  (sum, weight) => sum + weight,
  0,
);

function combinePatterns(patterns: readonly RegExp[], flags: string): RegExp | undefined {
  if (patterns.length === 0) {
    return undefined;
  }
  return new RegExp(patterns.map((pattern) => `(?:${pattern.source})`).join('|'), flags);
}

const ANY_INJECTION_INSENSITIVE = combinePatterns(
  INJECTION_PATTERNS.filter(({ pattern }) => pattern.ignoreCase).map(({ pattern }) => pattern),
  'i',
);
const ANY_INJECTION_SENSITIVE = combinePatterns(
  INJECTION_PATTERNS.filter(({ pattern }) => !pattern.ignoreCase).map(({ pattern }) => pattern),
  '',
);

function maybeInjection(text: string): boolean {
  return (
    ANY_INJECTION_INSENSITIVE?.test(text) === true || ANY_INJECTION_SENSITIVE?.test(text) === true
  );
}

/**
 * Scan text for injection patterns. Returns matched categories with total confidence.
 */
export function scanForInjection(text: string): { patternsFound: string[]; confidence: number } {
  const readable = normalizeForScan(text);
  if (!maybeInjection(readable)) {
    return { patternsFound: [], confidence: 0 };
  }

  const matchedCategories = new Set<string>();
  let weightSum = 0;

  for (const { category, pattern, weight } of INJECTION_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(readable)) {
      if (!matchedCategories.has(category)) {
        matchedCategories.add(category);
        weightSum += weight;
      }
    }
  }

  const confidence = MAX_POSSIBLE_WEIGHT > 0 ? Math.min(weightSum / MAX_POSSIBLE_WEIGHT, 1) : 0;
  return { patternsFound: [...matchedCategories], confidence };
}

/**
 * Scan untrusted tool result for injection patterns.
 * Only runs when the tool is untrusted (same gate as L2).
 * Updates session.injectionPatternsFound.
 */
export function scanInjectionInResult(
  ctx: ToolCallContext,
  session: DetectionSession,
  isUntrusted: boolean,
): InjectionPatternsSignal | null {
  if (!isUntrusted) {
    return null;
  }

  const { patternsFound, confidence } = scanForInjection(ctx.toolResult);
  if (patternsFound.length === 0) {
    return null;
  }

  for (const pattern of patternsFound) {
    session.injectionPatternsFound.add(pattern);
  }

  return {
    layer: 'L2',
    signal: 'INJECTION_PATTERNS_DETECTED',
    turnId: ctx.turnId,
    patternsFound,
    confidence,
    timestamp: ctx.timestamp,
  };
}
