/**
 * Pluggable prompt-injection detectors fused with the regex scanner.
 *
 * Detectors are opt-in. The default `guard()` path never loads them.
 */

/** Why a detector result was replaced with the regex scanner. */
export type DetectorFailSafeReason = 'timeout' | 'load_failure' | 'missing_dependency' | 'error';

/** Result of one detector call. `score` is the injection probability in [0, 1]. */
export interface DetectorResult {
  readonly score: number;
  readonly label: string;
}

/** Async injection detector. Combined with `scanForInjection` when configured. */
export interface InjectionDetector {
  readonly id: string;
  detect(text: string): Promise<DetectorResult>;
}

/** Per-detector audit row recorded on the tool-call outcome. */
export interface DetectorAuditEntry {
  readonly id: string;
  readonly status: 'ok' | DetectorFailSafeReason;
  readonly score?: number;
  readonly label?: string;
  readonly reason?: string;
  readonly latencyMs: number;
}

/** Fusion of the regex scanner with zero or more detectors. */
export interface DetectorFusionResult {
  readonly patternsFound: readonly string[];
  readonly confidence: number;
  readonly regexConfidence: number;
  readonly fusedScore: number;
  readonly fusedLabel: 'injection' | 'benign';
  readonly detectors: readonly DetectorAuditEntry[];
}

/** Runtime knobs for detector fusion. */
export interface DetectorFusionConfig {
  readonly detectors?: readonly InjectionDetector[];
  /** Score at or above this value counts as injection. Default: 0.5. */
  readonly detectorThreshold?: number;
  /** Per-detector wall-clock cap. Default: 250 ms. */
  readonly detectorTimeoutMs?: number;
}
