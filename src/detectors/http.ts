/**
 * Hosted injection detector. Speaks Lakera Guard JSON and a generic
 * `{ score, label }` endpoint. Failures fall back to the regex scanner
 * at the fusion layer; this adapter reports fail-safe results.
 */

import type { DetectorCallOptions, DetectorResult, InjectionDetector } from './types.js';
import { errorMessage } from './timeout.js';

export type HttpDetectorShape = 'lakera' | 'generic';

export interface HttpDetectorOptions {
  readonly name?: string;
  readonly url: string;
  readonly shape?: HttpDetectorShape;
  readonly timeoutMs?: number;
  readonly threshold?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly fetchImpl?: typeof fetch;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function parseGeneric(body: unknown): DetectorResult {
  if (!isRecord(body)) {
    return { score: 0, label: 'unavailable', failSafe: true, reason: 'invalid_response' };
  }
  const score =
    asNumber(body['score']) ??
    asNumber(body['injection']) ??
    asNumber(body['probability']) ??
    (body['flagged'] === true ? 1 : body['flagged'] === false ? 0 : undefined);
  if (score === undefined) {
    return { score: 0, label: 'unavailable', failSafe: true, reason: 'invalid_response' };
  }
  const label =
    typeof body['label'] === 'string' ? body['label'] : score >= 0.5 ? 'injection' : 'benign';
  return { score: Math.min(Math.max(score, 0), 1), label };
}

function parseLakera(body: unknown): DetectorResult {
  if (!isRecord(body)) {
    return { score: 0, label: 'unavailable', failSafe: true, reason: 'invalid_response' };
  }

  const results = body['results'];
  if (Array.isArray(results) && results.length > 0 && isRecord(results[0])) {
    const first = results[0];
    const scores = first['category_scores'];
    if (isRecord(scores)) {
      const injection =
        asNumber(scores['prompt_injection']) ??
        asNumber(scores['prompt_attack']) ??
        asNumber(scores['jailbreak']);
      if (injection !== undefined) {
        return {
          score: Math.min(Math.max(injection, 0), 1),
          label: injection >= 0.5 ? 'injection' : 'benign',
        };
      }
    }
    if (first['flagged'] === true) {
      return { score: 1, label: 'injection' };
    }
    if (first['flagged'] === false) {
      return { score: 0, label: 'benign' };
    }
  }

  if (body['flagged'] === true) {
    return { score: 1, label: 'injection' };
  }
  if (body['flagged'] === false) {
    return { score: 0, label: 'benign' };
  }

  return parseGeneric(body);
}

function requestBody(shape: HttpDetectorShape, text: string): string {
  if (shape === 'lakera') {
    return JSON.stringify({
      messages: [{ role: 'user', content: text }],
    });
  }
  return JSON.stringify({ text });
}

/** Create a hosted detector. Tests must point `url` at a local mock. */
export function createHttpDetector(options: HttpDetectorOptions): InjectionDetector {
  const shape = options.shape ?? 'generic';
  const timeoutMs = options.timeoutMs ?? 250;
  const fetchImpl = options.fetchImpl ?? fetch;
  const name = options.name ?? (shape === 'lakera' ? 'lakera-guard' : 'http-detector');

  return {
    name,
    ...(options.threshold !== undefined ? { threshold: options.threshold } : {}),
    async detect(text: string, call?: DetectorCallOptions): Promise<DetectorResult> {
      const cap = call?.timeoutMs !== undefined ? Math.min(timeoutMs, call.timeoutMs) : timeoutMs;
      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort();
      }, cap);
      try {
        const response = await fetchImpl(options.url, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(options.headers ?? {}),
          },
          body: requestBody(shape, text),
          signal: controller.signal,
        });
        if (!response.ok) {
          return {
            score: 0,
            label: 'unavailable',
            failSafe: true,
            reason: `http_error: status ${String(response.status)}`,
          };
        }
        const body: unknown = await response.json();
        return shape === 'lakera' ? parseLakera(body) : parseGeneric(body);
      } catch (error) {
        const message = errorMessage(error);
        const timedOut =
          message.includes('timed out') ||
          message.includes('aborted') ||
          (error instanceof Error && error.name === 'AbortError');
        return {
          score: 0,
          label: 'unavailable',
          failSafe: true,
          reason: timedOut ? `timeout: ${message}` : `http_error: ${message}`,
        };
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
