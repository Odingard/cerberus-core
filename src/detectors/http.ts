/**
 * Hosted prompt-injection detector over HTTP.
 *
 * Supports Lakera Guard (`POST /v2/guard` with `messages`) and a generic JSON
 * endpoint (`POST { text }` → `{ score, label }`). Failures throw
 * {@link DetectorError}; fusion fail-safes to the regex scanner.
 */

import { DetectorError } from './errors.js';
import type { DetectorResult, InjectionDetector } from './types.js';

export type HttpDetectorShape = 'lakera' | 'generic';

export interface HttpDetectorOptions {
  readonly id?: string;
  readonly url: string;
  readonly shape?: HttpDetectorShape;
  readonly timeoutMs?: number;
  readonly headers?: Readonly<Record<string, string>>;
  /** Sent as `Authorization: Bearer …` when set. Never logged. */
  readonly apiKey?: string;
  readonly fetchImpl?: typeof fetch;
  /**
   * When the Lakera response has no breakdown, treat aggregate `flagged` as
   * injection only if the project is injection-only. Default: false.
   */
  readonly lakeraInjectionOnly?: boolean;
}

interface GenericDetectorResponse {
  readonly score?: unknown;
  readonly label?: unknown;
  readonly flagged?: unknown;
  readonly injection?: unknown;
}

interface LakeraBreakdownEntry {
  readonly detected?: unknown;
  readonly detector_type?: unknown;
  readonly result?: unknown;
}

interface LakeraGuardResponse {
  readonly flagged?: unknown;
  readonly breakdown?: unknown;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

function readScore(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function parseGeneric(payload: unknown): DetectorResult {
  const body = asRecord(payload) as GenericDetectorResponse | undefined;
  if (body === undefined) {
    throw new DetectorError('error', 'generic detector returned a non-object body');
  }
  const score = readScore(body.score);
  const label = typeof body.label === 'string' && body.label.length > 0 ? body.label : undefined;
  const flagged =
    typeof body.flagged === 'boolean'
      ? body.flagged
      : typeof body.injection === 'boolean'
        ? body.injection
        : undefined;
  if (score === undefined && label === undefined && flagged === undefined) {
    throw new DetectorError('error', 'generic detector returned no score, label, or flagged field');
  }
  const resolvedScore = score ?? (flagged === true ? 1 : 0);
  const resolvedLabel =
    label ?? (flagged === true || resolvedScore >= 0.5 ? 'injection' : 'benign');
  return { score: resolvedScore, label: resolvedLabel };
}

function isLakeraInjectionDetector(row: LakeraBreakdownEntry): boolean {
  const type = typeof row.detector_type === 'string' ? row.detector_type.toLowerCase() : '';
  const label = typeof row.result === 'string' ? row.result.toLowerCase() : '';
  return /prompt.?attack|prompt.?injection|jailbreak|inject/.test(`${type} ${label}`);
}

function parseLakera(payload: unknown, injectionOnly: boolean): DetectorResult {
  const body = asRecord(payload) as LakeraGuardResponse | undefined;
  if (body === undefined) {
    throw new DetectorError('error', 'Lakera Guard returned a non-object body');
  }
  const hasFlagged = typeof body.flagged === 'boolean';
  const breakdown = Array.isArray(body.breakdown) ? body.breakdown : undefined;
  if (!hasFlagged && breakdown === undefined) {
    throw new DetectorError('error', 'Lakera Guard returned no flagged verdict or breakdown');
  }
  let detected = false;
  if (breakdown !== undefined) {
    for (const entry of breakdown) {
      const row = asRecord(entry) as LakeraBreakdownEntry | undefined;
      if (row?.detected === true && isLakeraInjectionDetector(row)) {
        detected = true;
        break;
      }
    }
  } else if (injectionOnly && body.flagged === true) {
    detected = true;
  }
  return { score: detected ? 1 : 0, label: detected ? 'injection' : 'benign' };
}

function assertSafeDetectorUrl(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new DetectorError('error', 'detector URL is invalid');
  }
  const local =
    parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1';
  if (parsed.protocol === 'https:' || (parsed.protocol === 'http:' && local)) {
    return;
  }
  throw new DetectorError('error', 'hosted detectors require HTTPS except on localhost');
}

function urlsMatch(left: string, right: string): boolean {
  try {
    return new URL(left).href === new URL(right).href;
  } catch {
    return false;
  }
}

function requestBody(shape: HttpDetectorShape, text: string): string {
  if (shape === 'lakera') {
    return JSON.stringify({
      messages: [{ role: 'user', content: text }],
      breakdown: true,
    });
  }
  return JSON.stringify({ text });
}

/** Create an HTTP detector for Lakera Guard or a generic JSON endpoint. */
export function createHttpDetector(options: HttpDetectorOptions): InjectionDetector {
  const shape = options.shape ?? 'generic';
  const timeoutMs = options.timeoutMs ?? 250;
  const fetchImpl = options.fetchImpl ?? fetch;
  const id = options.id ?? (shape === 'lakera' ? 'lakera-guard' : 'http-detector');

  return {
    id,
    async detect(text: string): Promise<DetectorResult> {
      assertSafeDetectorUrl(options.url);
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        ...(options.headers ?? {}),
      };
      if (options.apiKey !== undefined && options.apiKey.length > 0) {
        headers['authorization'] = `Bearer ${options.apiKey}`;
      }

      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort();
      }, timeoutMs);

      try {
        const response = await fetchImpl(options.url, {
          method: 'POST',
          headers,
          body: requestBody(shape, text),
          signal: controller.signal,
          redirect: 'manual',
        });
        if (
          response.type === 'opaqueredirect' ||
          (response.status >= 300 && response.status < 400)
        ) {
          throw new DetectorError(
            'error',
            `detector HTTP redirect ${String(response.status)} is not followed`,
          );
        }
        if (response.url.length > 0 && !urlsMatch(response.url, options.url)) {
          throw new DetectorError('error', 'detector response URL differs from the configured URL');
        }
        if (!response.ok) {
          throw new DetectorError('error', `detector HTTP ${String(response.status)}`);
        }
        const payload: unknown = await response.json();
        return shape === 'lakera'
          ? parseLakera(payload, options.lakeraInjectionOnly === true)
          : parseGeneric(payload);
      } catch (error) {
        if (error instanceof DetectorError) {
          throw error;
        }
        if (error instanceof Error && error.name === 'AbortError') {
          throw new DetectorError('timeout', `${id} exceeded ${String(timeoutMs)}ms`);
        }
        throw new DetectorError(
          'error',
          error instanceof Error ? error.message : 'HTTP detector failed',
        );
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
