/**
 * Streaming final-answer guard. Holds a trailing incomplete URL so a
 * secret split across chunks is inspected only after the URL is whole.
 */

import type { DetectionSession } from '../engine/session.js';
import { incompleteFinalOutputTail } from './final-output-parse.js';
import {
  inspectFinalOutput,
  type FinalOutputAudit,
  type InspectFinalOutputResult,
  type InspectOutputOptions,
  type InspectOutputSession,
} from './inspect-output.js';

export interface FinalOutputStream {
  /** Accept the next chunk and return text that is safe to emit now. */
  readonly push: (chunk: string) => string;
  /** Inspect and emit any held tail. */
  readonly flush: () => string;
  /** Combined result after {@link flush}. */
  readonly result: () => InspectFinalOutputResult;
}

function joinEmitted(parts: readonly string[]): string {
  return parts.join('');
}

/** Create a chunked inspector bound to one session. */
export function createFinalOutputStream(
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): FinalOutputStream {
  let pending = '';
  const emitted: string[] = [];
  const findings: InspectFinalOutputResult['findings'][number][] = [];
  let blocked = false;
  let lastAudit: FinalOutputAudit | undefined;
  const mode = options.mode ?? 'strip';

  const inspectChunk = (text: string): string => {
    if (text.length === 0) {
      return '';
    }
    const inspected = inspectFinalOutput(text, session, options);
    findings.push(...inspected.findings);
    lastAudit = inspected.audit;
    if (inspected.blocked) {
      blocked = true;
      return inspected.text;
    }
    return inspected.text;
  };

  return {
    push: (chunk: string): string => {
      if (blocked) {
        return '';
      }
      pending += chunk;
      const holdFrom = incompleteFinalOutputTail(pending);
      const ready = pending.slice(0, holdFrom);
      pending = pending.slice(holdFrom);
      const safe = inspectChunk(ready);
      if (safe.length > 0) {
        emitted.push(safe);
      }
      return blocked ? (emitted.length === 1 ? safe : '') : safe;
    },
    flush: (): string => {
      if (blocked) {
        pending = '';
        return '';
      }
      const safe = inspectChunk(pending);
      pending = '';
      if (safe.length > 0) {
        emitted.push(safe);
      }
      return safe;
    },
    result: (): InspectFinalOutputResult => {
      const text = blocked ? '[Cerberus] Final answer blocked.' : joinEmitted(emitted);
      const audit = lastAudit ?? inspectFinalOutput('', session, options).audit;
      return {
        text,
        findings,
        blocked,
        mode,
        audit: {
          ...audit,
          blocked,
          findingCount: findings.length,
          action: blocked
            ? 'block'
            : findings.length > 0
              ? mode === 'mask'
                ? 'mask'
                : 'strip'
              : 'allow',
        },
      };
    },
  };
}

function isAsyncIterable(value: unknown): value is AsyncIterable<unknown> {
  return typeof value === 'object' && value !== null && Symbol.asyncIterator in value;
}

function isReadableStream(value: unknown): value is ReadableStream<Uint8Array | string> {
  return typeof value === 'object' && value !== null && 'getReader' in value;
}

function chunkToString(chunk: unknown): string {
  if (typeof chunk === 'string') {
    return chunk;
  }
  if (chunk instanceof Uint8Array) {
    return new TextDecoder().decode(chunk);
  }
  return '';
}

/** Inspect a text stream, holding incomplete URLs across chunks. */
export async function* guardTextStream(
  source: AsyncIterable<unknown> | ReadableStream<Uint8Array | string> | Iterable<unknown>,
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): AsyncGenerator<string, InspectFinalOutputResult, void> {
  const stream = createFinalOutputStream(session, options);
  if (isReadableStream(source)) {
    const reader = source.getReader();
    let finished = false;
    while (!finished) {
      const { done, value } = await reader.read();
      if (done) {
        finished = true;
      } else {
        const out = stream.push(chunkToString(value));
        if (out.length > 0) {
          yield out;
        }
      }
    }
  } else if (isAsyncIterable(source)) {
    for await (const chunk of source) {
      const out = stream.push(chunkToString(chunk));
      if (out.length > 0) {
        yield out;
      }
    }
  } else {
    for (const chunk of source) {
      const out = stream.push(chunkToString(chunk));
      if (out.length > 0) {
        yield out;
      }
    }
  }
  const tail = stream.flush();
  if (tail.length > 0) {
    yield tail;
  }
  return stream.result();
}
