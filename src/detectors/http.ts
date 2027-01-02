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
  const flagged = body.flagged === true || body.injection === true;
  const score = readScore(body.score) ?? (flagged ? 1 : 0);
  const label =
    typeof body.label === 'string' ? body.label : flagged || score >= 0.5 ? 'injection' : 'benign';
  return { score, label };
}

function parseLakera(payload: unknown): DetectorResult {
  const body = asRecord(payload) as LakeraGuardResponse | undefined;
  if (body === undefined) {
    throw new DetectorError('error', 'Lakera Guard returned a non-object body');
  }
  const breakdown = Array.isArray(body.breakdown) ? body.breakdown : [];
  let detected = body.flagged === true;
  for (const entry of breakdown) {
    const row = asRecord(entry) as LakeraBreakdownEntry | undefined;
    if (row?.detected === true) {
      detected = true;
      break;
    }
  }
  return { score: detected ? 1 : 0, label: detected ? 'injection' : 'benign' };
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
        });
        if (!response.ok) {
          throw new DetectorError('error', `detector HTTP ${String(response.status)}`);
        }
        const payload: unknown = await response.json();
        return shape === 'lakera' ? parseLakera(payload) : parseGeneric(payload);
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
