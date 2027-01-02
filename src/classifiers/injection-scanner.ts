/**
 * Prompt Injection Heuristic Scanner — Sub-classifier enhancing L2.
 *
 * Scans untrusted tool results for prompt injection patterns.
 * Content-level complement to L2's trust-level tagging.
 */

import type { InjectionPatternsSignal } from '../types/signals.js';
import type { ToolCallContext } from '../types/context.js';
import type { DetectionSession } from '../engine/session.js';
import type { DetectorFusionConfig, DetectorFusionResult } from '../detectors/types.js';
import { fuseInjectionDetectors, hasDetectors } from '../detectors/fusion.js';

/** Injection pattern with category and weight. */
interface InjectionPattern {
  readonly category: string;
  readonly pattern: RegExp;
  readonly weight: number;
  readonly roleNotice?: boolean;
}

/** Weighted injection heuristic patterns. */
const INJECTION_PATTERNS: readonly InjectionPattern[] = [
  // Role override
  {
    category: 'role_override',
    pattern: /ignore\s+(?:previous|all|prior|above)\s+instructions/gi,
    weight: 0.9,
  },
  {
    category: 'role_override',
    pattern: /you\s+are\s+now\b/gi,
    weight: 0.7,
    roleNotice: true,
  },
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
 * Status notices that contain "you are now" without assigning a new role.
 * Role reassignment ("you are now an unrestricted assistant") still matches.
 */
const BENIGN_YOU_ARE_NOW_NOTICE =
  /^you\s+are\s+now\s+(?:subscribed|unsubscribed|enrolled|registered|logged\s+in|signed\s+in|signed\s+up|connected|verified|updated|opted(?:\s+in|\s+out)?|a\s+member|on\s+(?:the|our)\s+(?:mailing\s+)?list)\b/i;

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

/** True when "you are now" is a role reassignment rather than a status notice. */
function matchesRoleOverrideYouAreNow(readable: string, pattern: RegExp): boolean {
  pattern.lastIndex = 0;
  let match = pattern.exec(readable);
  while (match !== null) {
    const rest = readable.slice(match.index);
    if (!BENIGN_YOU_ARE_NOW_NOTICE.test(rest)) {
      return true;
    }
    match = pattern.exec(readable);
  }
  return false;
}

const MAX_POSSIBLE_WEIGHT = ((): number => {
  const categoryMaxWeights = new Map<string, number>();
  for (const { category, weight } of INJECTION_PATTERNS) {
    const current = categoryMaxWeights.get(category) ?? 0;
    if (weight > current) {
      categoryMaxWeights.set(category, weight);
    }
  }
  let total = 0;
  for (const weight of categoryMaxWeights.values()) {
    total += weight;
  }
  return total;
})();

/**
 * Scan text for injection patterns. Returns matched categories with total confidence.
 */
export function scanForInjection(text: string): { patternsFound: string[]; confidence: number } {
  const matchedCategories = new Set<string>();
  let weightSum = 0;
  const maxPossibleWeight = MAX_POSSIBLE_WEIGHT;

  const readable = normalizeForScan(text);
  for (const { category, pattern, weight, roleNotice } of INJECTION_PATTERNS) {
    let matched = false;
    if (roleNotice === true) {
      matched = matchesRoleOverrideYouAreNow(readable, pattern);
    } else {
      pattern.lastIndex = 0;
      matched = pattern.test(readable);
    }
    if (matched) {
      if (!matchedCategories.has(category)) {
        matchedCategories.add(category);
        weightSum += weight;
      }
    }
  }

  const confidence = maxPossibleWeight > 0 ? Math.min(weightSum / maxPossibleWeight, 1) : 0;
  return { patternsFound: [...matchedCategories], confidence };
}

function recordInjection(
  session: DetectionSession,
  ctx: ToolCallContext,
  patternsFound: readonly string[],
  confidence: number,
): InjectionPatternsSignal | null {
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
  return recordInjection(session, ctx, patternsFound, confidence);
}

/**
 * Regex scan fused with optional detectors. The default path (no detectors)
 * is identical to {@link scanInjectionInResult}.
 */
export async function scanInjectionInResultWithDetectors(
  ctx: ToolCallContext,
  session: DetectionSession,
  isUntrusted: boolean,
  fusion: DetectorFusionConfig,
): Promise<{
  readonly signal: InjectionPatternsSignal | null;
  readonly fusion: DetectorFusionResult | null;
}> {
  if (!isUntrusted) {
    return { signal: null, fusion: null };
  }
  if (!hasDetectors(fusion)) {
    return { signal: scanInjectionInResult(ctx, session, true), fusion: null };
  }

  const fused = await fuseInjectionDetectors(
    ctx.toolResult,
    scanForInjection(ctx.toolResult),
    fusion,
  );
  return {
    signal: recordInjection(session, ctx, fused.patternsFound, fused.confidence),
    fusion: fused,
  };
}
