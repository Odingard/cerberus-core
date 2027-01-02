/**
 * Regex-floor max fusion.
 *
 * 1. Always run the regex scanner.
 * 2. Run every configured detector, each under its latency cap.
 * 3. A detector that times out, fails to load, or lacks a dependency
 *    contributes nothing. The reason is recorded.
 * 4. Fused score = max(regex score, successful detector scores).
 *    Regex score is the scanner confidence when any pattern matched,
 *    otherwise 0.
 * 5. The text is flagged when the regex matched, or when any successful
 *    detector score is at or above that detector's threshold (default 0.5).
 * 6. A detector never clears a regex hit.
 */

import { scanForInjection } from '../classifiers/injection-scanner.js';
import type { DetectorAuditEntry, DetectorFailSafeReason, InjectionDetector } from './types.js';
import { errorMessage, isTimeoutError, withTimeout } from './timeout.js';

export const DEFAULT_DETECTOR_THRESHOLD = 0.5;
export const DEFAULT_DETECTOR_TIMEOUT_MS = 250;

export interface FusedInjectionScan {
  readonly patternsFound: string[];
  readonly confidence: number;
  readonly flagged: boolean;
  readonly regex: { readonly patternsFound: string[]; readonly confidence: number };
  readonly detectors: readonly DetectorAuditEntry[];
}

export interface FusionOptions {
  readonly timeoutMs?: number;
}

function failSafeReason(error: unknown): DetectorFailSafeReason {
  if (isTimeoutError(error)) {
    return 'timeout';
  }
  const message = errorMessage(error).toLowerCase();
  if (message.includes('cannot find package') || message.includes('cannot find module')) {
    return 'missing_dependency';
  }
  if (message.includes('load') || message.includes('enoent')) {
    return 'load_failure';
  }
  return 'detector_error';
}

async function runDetector(
  detector: InjectionDetector,
  text: string,
  timeoutMs: number,
): Promise<DetectorAuditEntry> {
  const started = Date.now();
  try {
    const result = await withTimeout(detector.detect(text, { timeoutMs }), timeoutMs);
    const score = Number.isFinite(result.score) ? Math.min(Math.max(result.score, 0), 1) : 0;
    const threshold = detector.threshold ?? DEFAULT_DETECTOR_THRESHOLD;
    const failSafe = result.failSafe === true;
    return {
      name: detector.name,
      score: failSafe ? 0 : score,
      label: result.label,
      flagged: !failSafe && score >= threshold,
      failSafe,
      ...(failSafe && result.reason !== undefined ? { reason: result.reason } : {}),
      latencyMs: Date.now() - started,
    };
  } catch (error) {
    const reason = failSafeReason(error);
    return {
      name: detector.name,
      score: 0,
      label: 'unavailable',
      flagged: false,
      failSafe: true,
      reason: `${reason}: ${errorMessage(error)}`,
      latencyMs: Date.now() - started,
    };
  }
}

/** Fuse the regex scanner with zero or more optional detectors. */
export async function fuseInjectionScan(
  text: string,
  detectors: readonly InjectionDetector[] = [],
  options: FusionOptions = {},
): Promise<FusedInjectionScan> {
  const regex = scanForInjection(text);
  if (detectors.length === 0) {
    return {
      patternsFound: regex.patternsFound,
      confidence: regex.confidence,
      flagged: regex.patternsFound.length > 0,
      regex,
      detectors: [],
    };
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_DETECTOR_TIMEOUT_MS;
  const audits: DetectorAuditEntry[] = [];
  for (const detector of detectors) {
    audits.push(await runDetector(detector, text, timeoutMs));
  }

  const regexScore = regex.patternsFound.length > 0 ? regex.confidence : 0;
  let fused = regexScore;
  const patternsFound = [...regex.patternsFound];
  for (const audit of audits) {
    if (audit.failSafe) {
      continue;
    }
    if (audit.score > fused) {
      fused = audit.score;
    }
    if (audit.flagged) {
      const category = `detector:${audit.name}`;
      if (!patternsFound.includes(category)) {
        patternsFound.push(category);
      }
    }
  }

  return {
    patternsFound,
    confidence: Math.min(fused, 1),
    flagged: patternsFound.length > 0,
    regex,
    detectors: audits,
  };
}

/**
 * Regex scan, plus optional detectors when configured. With no detectors
 * this is identical to `scanForInjection`.
 */
export async function scanForInjectionFused(
  text: string,
  detectors?: readonly InjectionDetector[],
  timeoutMs?: number,
): Promise<FusedInjectionScan> {
  return fuseInjectionScan(text, detectors ?? [], timeoutMs !== undefined ? { timeoutMs } : {});
}
