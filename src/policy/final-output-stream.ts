/**
 * Streaming final-answer guard. Holds a trailing incomplete URL so a
 * secret split across chunks is inspected only after the URL is whole.
 */

import type { DetectionSession } from '../engine/session.js';
import {
  incompleteBareHostTail,
  incompleteFinalOutputTail,
  incompleteSurrogateTail,
} from './final-output-parse.js';
import {
  DEFAULT_FINAL_OUTPUT_STREAM_MAX_BYTES,
  inspectFinalOutput,
  type FinalOutputAudit,
  type InspectFinalOutputResult,
  type InspectOutputOptions,
  type InspectOutputSession,
} from './inspect-output.js';

const BLOCKED_ANSWER = '[Cerberus] Final answer blocked.';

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

function sessionNeedles(session: InspectOutputSession): string[] {
  const values = [
    ...session.privateValues,
    ...session.privilegedValues,
    ...(session.detectedSecrets ?? []),
  ];
  return values.map((value) => value.trim().toLowerCase()).filter((value) => value.length >= 2);
}

/** Hold a suffix that may still become a recorded private value. */
export function incompletePrivateValueTail(text: string, session: InspectOutputSession): number {
  if (text.length === 0) {
    return 0;
  }
  const lower = text.toLowerCase();
  let holdFrom = text.length;
  for (const needle of sessionNeedles(session)) {
    const maxPrefix = Math.min(needle.length - 1, text.length);
    for (let length = maxPrefix; length >= 1; length -= 1) {
      if (lower.endsWith(needle.slice(0, length))) {
        holdFrom = Math.min(holdFrom, text.length - length);
        break;
      }
    }
    const digits = needle.replace(/\D/g, '');
    if (digits.length >= 9) {
      const trailing = /[\d.\-\s]+$/u.exec(text);
      if (trailing !== null && trailing.index !== undefined) {
        const seen = trailing[0].replace(/\D/g, '');
        if (seen.length > 0 && digits.startsWith(seen) && seen.length < digits.length) {
          holdFrom = Math.min(holdFrom, trailing.index);
        }
      }
    }
  }
  const encodedTail = /[A-Za-z0-9+/_=-]+$/u.exec(text);
  if (encodedTail !== null && encodedTail.index !== undefined && /[0-9+/=]/u.test(encodedTail[0])) {
    holdFrom = Math.min(holdFrom, encodedTail.index);
  }
  return holdFrom;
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
  const maxBytes = options.maxStreamBufferBytes ?? DEFAULT_FINAL_OUTPUT_STREAM_MAX_BYTES;
  const maxMs = options.maxStreamBufferMs;
  const startedAt = Date.now();

  const failSafe = (): string => {
    blocked = true;
    pending = '';
    lastAudit = {
      action: 'block',
      mode,
      blocked: true,
      findingCount: findings.length,
      hosts: [],
      kinds: [],
    };
    if (!emitted.includes(BLOCKED_ANSWER)) {
      emitted.push(BLOCKED_ANSWER);
    }
    return BLOCKED_ANSWER;
  };

  const overLimit = (): boolean => {
    if (Buffer.byteLength(pending, 'utf8') > maxBytes) {
      return true;
    }
    return maxMs !== undefined && Date.now() - startedAt > maxMs;
  };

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

  const holdIndex = (text: string): number => {
    const urlHold = incompleteFinalOutputTail(text);
    const hostHold =
      session.privateValues.size > 0 ||
      session.privilegedValues.size > 0 ||
      (session.detectedSecrets !== undefined && session.detectedSecrets.size > 0)
        ? incompleteBareHostTail(text)
        : text.length;
    const held = Math.min(urlHold, hostHold, incompleteSurrogateTail(text));
    if (mode === 'block') {
      return held;
    }
    return Math.min(held, incompletePrivateValueTail(text, session));
  };

  return {
    push: (chunk: string): string => {
      if (blocked) {
        return '';
      }
      pending += chunk;
      if (overLimit()) {
        return failSafe();
      }
      if (mode === 'block') {
        return '';
      }
      const holdFrom = holdIndex(pending);
      const ready = pending.slice(0, holdFrom);
      pending = pending.slice(holdFrom);
      const safe = inspectChunk(ready);
      if (safe.length > 0) {
        emitted.push(safe);
      }
      return safe;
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
      const text = blocked ? BLOCKED_ANSWER : joinEmitted(emitted);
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

/** Decode stream chunks, keeping split UTF-8 sequences across calls. */
export function createStreamChunkDecoder(): {
  readonly decode: (chunk: unknown) => string;
  readonly flush: () => string;
} {
  const decoder = new TextDecoder();
  return {
    decode: (chunk: unknown): string => {
      if (typeof chunk === 'string') {
        return chunk;
      }
      if (chunk instanceof Uint8Array) {
        return decoder.decode(chunk, { stream: true });
      }
      return '';
    },
    flush: (): string => decoder.decode(),
  };
}

async function* readReadableStream(
  source: ReadableStream<Uint8Array | string>,
): AsyncGenerator<string, void, void> {
  const reader = source.getReader();
  const decoder = createStreamChunkDecoder();
  try {
    let finished = false;
    while (!finished) {
      const { done, value } = await reader.read();
      if (done) {
        finished = true;
      } else {
        const text = decoder.decode(value);
        if (text.length > 0) {
          yield text;
        }
      }
    }
    const tail = decoder.flush();
    if (tail.length > 0) {
      yield tail;
    }
  } finally {
    reader.releaseLock();
  }
}

/** Inspect a text stream, holding incomplete URLs across chunks. */
export async function* guardTextStream(
  source: AsyncIterable<unknown> | ReadableStream<Uint8Array | string> | Iterable<unknown>,
  session: InspectOutputSession | DetectionSession,
  options: InspectOutputOptions = {},
): AsyncGenerator<string, InspectFinalOutputResult, void> {
  const stream = createFinalOutputStream(session, options);
  const decoder = createStreamChunkDecoder();
  const emit = function* (text: string): Generator<string, void, void> {
    const out = stream.push(text);
    if (out.length > 0) {
      yield out;
    }
  };
  if (isReadableStream(source)) {
    for await (const chunk of readReadableStream(source)) {
      yield* emit(chunk);
    }
  } else if (isAsyncIterable(source)) {
    for await (const chunk of source) {
      yield* emit(decoder.decode(chunk));
    }
    const decodedTail = decoder.flush();
    if (decodedTail.length > 0) {
      yield* emit(decodedTail);
    }
  } else {
    for (const chunk of source) {
      yield* emit(decoder.decode(chunk));
    }
    const decodedTail = decoder.flush();
    if (decodedTail.length > 0) {
      yield* emit(decodedTail);
    }
  }
  const tail = stream.flush();
  if (tail.length > 0) {
    yield tail;
  }
  return stream.result();
}
