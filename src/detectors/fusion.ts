/**
 * Fusion rule for the regex scanner and optional detectors.
 *
 * 1. Always run `scanForInjection`. A regex hit is injection, even if every
 *    detector scores the text as benign.
 * 2. Run each detector independently, with a per-call timeout.
 * 3. A detector hit is a successful result whose label is injection-like
 *    (`injection`, `jailbreak`, `unsafe`, `attack`, `malicious`) or whose
 *    score is at least `detectorThreshold` (default 0.5).
 * 4. On timeout, load failure, missing optional dependency, or any other
 *    detector error, ignore that detector and keep the regex result. Record
 *    the reason on the audit row.
 * 5. Combined score is the maximum of the regex confidence and every
 *    successful detector score. Combined label is `injection` when the regex
 *    matched or any detector hit; otherwise `benign`.
 * 6. If every detector fails, the fused result equals the regex result.
 */

import { z } from 'zod';

import { DetectorError, isMissingDependency } from './errors.js';
import { withTimeout } from './timeout.js';
import type {
  DetectorAuditEntry,
  DetectorFailSafeReason,
  DetectorFusionConfig,
  DetectorFusionResult,
  DetectorResult,
  InjectionDetector,
} from './types.js';

const DetectorResultSchema = z.object({
  score: z.number().finite(),
  label: z.string().min(1),
});

const DEFAULT_THRESHOLD = 0.5;
const DEFAULT_TIMEOUT_MS = 250;
const INJECTION_LABELS = new Set([
  'injection',
  'inject',
  'jailbreak',
  'unsafe',
  'attack',
  'malicious',
  'prompt_injection',
  'prompt-injection',
  'label_1',
  '1',
]);

export function hasDetectors(config: DetectorFusionConfig | undefined): boolean {
  return (config?.detectors?.length ?? 0) > 0;
}

function clampScore(score: number): number {
  if (!Number.isFinite(score)) {
    return 0;
  }
  return Math.min(1, Math.max(0, score));
}

function isInjectionLabel(label: string): boolean {
  return INJECTION_LABELS.has(label.trim().toLowerCase());
}

function detectorHit(result: DetectorResult, threshold: number): boolean {
  return isInjectionLabel(result.label) || result.score >= threshold;
}

function failSafeReason(error: unknown): { reason: DetectorFailSafeReason; message: string } {
  if (error instanceof DetectorError) {
    return { reason: error.reason, message: error.message };
  }
  if (isMissingDependency(error)) {
    return {
      reason: 'missing_dependency',
      message: error instanceof Error ? error.message : 'optional dependency missing',
    };
  }
  return {
    reason: 'error',
    message: error instanceof Error ? error.message : 'detector failed',
  };
}

async function runDetector(
  detector: InjectionDetector,
  text: string,
  timeoutMs: number,
): Promise<DetectorAuditEntry> {
  const started = Date.now();
  try {
    const raw = await withTimeout(detector.detect(text), timeoutMs, detector.id);
    const parsed = DetectorResultSchema.safeParse(raw);
    if (!parsed.success) {
      throw new DetectorError('error', `${detector.id} returned an invalid score or label`);
    }
    return {
      id: detector.id,
      status: 'ok',
      score: clampScore(parsed.data.score),
      label: parsed.data.label,
      latencyMs: Date.now() - started,
    };
  } catch (error) {
    const failed = failSafeReason(error);
    return {
      id: detector.id,
      status: failed.reason,
      reason: failed.message,
      latencyMs: Date.now() - started,
    };
  }
}

/** Combine a regex scan with configured detectors. */
export async function fuseInjectionDetectors(
  text: string,
  regex: { readonly patternsFound: readonly string[]; readonly confidence: number },
  config: DetectorFusionConfig = {},
): Promise<DetectorFusionResult> {
  const detectors = config.detectors ?? [];
  if (detectors.length === 0) {
    const injected = regex.patternsFound.length > 0;
    return {
      patternsFound: regex.patternsFound,
      confidence: regex.confidence,
      regexConfidence: regex.confidence,
      fusedScore: regex.confidence,
      fusedLabel: injected ? 'injection' : 'benign',
      detectors: [],
    };
  }

  const threshold = config.detectorThreshold ?? DEFAULT_THRESHOLD;
  const timeoutMs = config.detectorTimeoutMs ?? DEFAULT_TIMEOUT_MS;
  const audits = await Promise.all(
    detectors.map((detector) => runDetector(detector, text, timeoutMs)),
  );

  const patterns = new Set(regex.patternsFound);
  let fusedScore = regex.confidence;
  let detectorHitFound = false;

  for (const audit of audits) {
    if (audit.status !== 'ok' || audit.score === undefined || audit.label === undefined) {
      continue;
    }
    fusedScore = Math.max(fusedScore, audit.score);
    if (detectorHit({ score: audit.score, label: audit.label }, threshold)) {
      detectorHitFound = true;
      patterns.add(`detector:${audit.id}`);
    }
  }

  const injected = regex.patternsFound.length > 0 || detectorHitFound;
  return {
    patternsFound: [...patterns],
    confidence: injected ? Math.max(fusedScore, regex.confidence) : fusedScore,
    regexConfidence: regex.confidence,
    fusedScore,
    fusedLabel: injected ? 'injection' : 'benign',
    detectors: audits,
  };
}
