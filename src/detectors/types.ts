/**
 * Pluggable prompt-injection detectors.
 *
 * The default install ships only the regex scanner. Optional detectors
 * (local ONNX, hosted HTTP, or a host-supplied plugin) implement this
 * interface and are fused with the regex result.
 */

/** Result of one detector call. `score` is P(injection) in [0, 1]. */
export interface DetectorResult {
  readonly score: number;
  readonly label: string;
  /** True when the detector could not run and contributed nothing. */
  readonly failSafe?: boolean;
  /** Why the detector failed safe, when {@link failSafe} is true. */
  readonly reason?: string;
}

/** Optional per-call controls passed by the fusion layer. */
export interface DetectorCallOptions {
  readonly timeoutMs?: number;
}

/**
 * Async injection detector. Hosts may supply their own implementation
 * through `guard({ detectors: [...] })`.
 */
export interface InjectionDetector {
  readonly name: string;
  /**
   * Score above which this detector counts as a hit. Default: 0.5.
   * Fusion never uses this to suppress a regex match.
   */
  readonly threshold?: number;
  detect(text: string, options?: DetectorCallOptions): Promise<DetectorResult>;
}

/** Per-detector record stored on the fused scan and on decision metadata. */
export interface DetectorAuditEntry {
  readonly name: string;
  readonly score: number;
  readonly label: string;
  readonly flagged: boolean;
  readonly failSafe: boolean;
  readonly reason?: string;
  readonly latencyMs: number;
}

/** Why a configured detector did not contribute a score. */
export type DetectorFailSafeReason =
  | 'timeout'
  | 'missing_dependency'
  | 'load_failure'
  | 'http_error'
  | 'invalid_response'
  | 'detector_error';
