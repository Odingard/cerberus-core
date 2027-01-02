/**
 * Optional local ONNX prompt-injection classifier.
 *
 * `onnxruntime-node` and `@huggingface/transformers` are optional peer
 * dependencies and are loaded only when this adapter runs. A missing
 * dependency, load failure, or timeout returns a fail-safe result so
 * fusion can keep the regex verdict.
 */

import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';

import type { DetectorCallOptions, DetectorResult, InjectionDetector } from './types.js';
import { errorMessage, isTimeoutError, withTimeout } from './timeout.js';
import { loadWordPieceTokenizer } from './wordpiece.js';

export type OnnxDetectorPreset = 'protectai-deberta-v2' | 'distilbert-fmops' | 'prompt-guard-2';

export interface OnnxTokenizer {
  encode(text: string): { inputIds: number[]; attentionMask: number[] };
}

export interface OnnxTensorLike {
  readonly data: ArrayLike<number>;
  readonly dims?: readonly number[];
}

export interface OnnxSessionLike {
  run(feeds: Record<string, unknown>): Promise<Record<string, OnnxTensorLike>>;
}

export interface OnnxRuntimeLike {
  createSession(modelPath: string): Promise<OnnxSessionLike>;
  tensor(type: 'int64', data: BigInt64Array, dims: readonly number[]): unknown;
}

export interface OnnxDetectorOptions {
  readonly name?: string;
  readonly modelPath: string;
  readonly tokenizerPath?: string;
  readonly preset?: OnnxDetectorPreset;
  readonly timeoutMs?: number;
  readonly threshold?: number;
  readonly maxLength?: number;
  readonly injectionClassIndex?: number;
  readonly runtime?: OnnxRuntimeLike;
  readonly tokenizer?: OnnxTokenizer;
}

interface AsyncTokenizer {
  encode(text: string, maxLength: number): Promise<{ inputIds: number[]; attentionMask: number[] }>;
}

const PRESET_DEFAULTS: Record<
  OnnxDetectorPreset,
  { readonly injectionClassIndex: number; readonly maxLength: number; readonly threshold: number }
> = {
  'protectai-deberta-v2': { injectionClassIndex: 1, maxLength: 512, threshold: 0.5 },
  'distilbert-fmops': { injectionClassIndex: 1, maxLength: 512, threshold: 0.5 },
  'prompt-guard-2': { injectionClassIndex: 1, maxLength: 512, threshold: 0.5 },
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function softmaxInjection(logits: ArrayLike<number>, injectionIndex: number): number {
  const values = Array.from(logits, (value) => Number(value));
  if (values.length === 0) {
    return 0;
  }
  if (values.length === 1) {
    const only = values[0] ?? 0;
    return 1 / (1 + Math.exp(-only));
  }
  const max = Math.max(...values);
  const exps = values.map((value) => Math.exp(value - max));
  const sum = exps.reduce((total, value) => total + value, 0);
  const chosen = exps[injectionIndex] ?? exps[exps.length - 1] ?? 0;
  return sum > 0 ? chosen / sum : 0;
}

async function importOptional(specifier: string): Promise<unknown> {
  try {
    return await import(specifier);
  } catch (error) {
    throw new Error(`missing_dependency:${specifier}: ${errorMessage(error)}`);
  }
}

function isArrayLike(value: unknown): value is ArrayLike<number> {
  if (Array.isArray(value) || ArrayBuffer.isView(value)) {
    return true;
  }
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  return typeof Reflect.get(value, 'length') === 'number';
}

function asTensor(value: unknown): OnnxTensorLike | undefined {
  if (!isRecord(value) || !isArrayLike(value['data'])) {
    return undefined;
  }
  return { data: value['data'] };
}

function tensorToNumbers(value: unknown): number[] {
  if (Array.isArray(value)) {
    return value.flatMap((entry) => tensorToNumbers(entry));
  }
  if (isRecord(value) && isArrayLike(value['data'])) {
    return Array.from(value['data'], (item) => Number(item));
  }
  if (typeof value === 'number') {
    return [value];
  }
  return [];
}

async function loadRuntime(): Promise<OnnxRuntimeLike> {
  const mod = await importOptional('onnxruntime-node');
  if (!isRecord(mod)) {
    throw new Error('load_failure: onnxruntime-node did not export InferenceSession');
  }
  const sessionApi =
    mod['InferenceSession'] ??
    (isRecord(mod['default']) ? mod['default']['InferenceSession'] : undefined);
  const tensorApi =
    mod['Tensor'] ?? (isRecord(mod['default']) ? mod['default']['Tensor'] : undefined);
  if (sessionApi === undefined || sessionApi === null) {
    throw new Error('load_failure: onnxruntime-node did not export InferenceSession');
  }
  const createUnknown: unknown =
    typeof sessionApi === 'object' || typeof sessionApi === 'function'
      ? Reflect.get(sessionApi, 'create')
      : undefined;
  if (typeof createUnknown !== 'function' || typeof tensorApi !== 'function') {
    throw new Error('load_failure: onnxruntime-node exports are incomplete');
  }
  return {
    async createSession(modelPath: string): Promise<OnnxSessionLike> {
      const session: unknown = await Promise.resolve(
        Reflect.apply(createUnknown, sessionApi, [modelPath]),
      );
      if (!isRecord(session) || typeof session['run'] !== 'function') {
        throw new Error('load_failure: invalid inference session');
      }
      return {
        async run(feeds: Record<string, unknown>): Promise<Record<string, OnnxTensorLike>> {
          const run = session['run'];
          if (typeof run !== 'function') {
            throw new Error('load_failure: session.run is missing');
          }
          const output: unknown = await Promise.resolve(Reflect.apply(run, session, [feeds]));
          if (!isRecord(output)) {
            throw new Error('load_failure: session.run returned no tensors');
          }
          const tensors: Record<string, OnnxTensorLike> = {};
          for (const [key, value] of Object.entries(output)) {
            const tensor = asTensor(value);
            if (tensor !== undefined) {
              tensors[key] = tensor;
            }
          }
          return tensors;
        },
      };
    },
    tensor(type: 'int64', data: BigInt64Array, dims: readonly number[]): unknown {
      return Reflect.construct(tensorApi, [type, data, dims]);
    },
  };
}

async function resolveTokenizer(tokenizerPath: string, maxLength: number): Promise<AsyncTokenizer> {
  const vocabPath = tokenizerPath.endsWith('vocab.txt')
    ? tokenizerPath
    : join(tokenizerPath, 'vocab.txt');
  const siblingVocab = join(dirname(tokenizerPath), 'vocab.txt');
  if (existsSync(vocabPath)) {
    return asAsyncTokenizer(loadWordPieceTokenizer(vocabPath, maxLength));
  }
  if (existsSync(siblingVocab)) {
    return asAsyncTokenizer(loadWordPieceTokenizer(siblingVocab, maxLength));
  }
  return loadAsyncTokenizer(tokenizerPath);
}

async function loadAsyncTokenizer(tokenizerPath: string): Promise<AsyncTokenizer> {
  const mod = await importOptional('@huggingface/transformers');
  if (!isRecord(mod)) {
    throw new Error('load_failure: @huggingface/transformers did not load');
  }
  const autoTokenizer = mod['AutoTokenizer'];
  const fromPretrained: unknown =
    typeof autoTokenizer === 'function' || isRecord(autoTokenizer)
      ? Reflect.get(autoTokenizer, 'from_pretrained')
      : undefined;
  if (typeof fromPretrained !== 'function') {
    throw new Error('load_failure: AutoTokenizer.from_pretrained is missing');
  }
  const tokenizer: unknown = await Promise.resolve(
    Reflect.apply(fromPretrained, autoTokenizer, [tokenizerPath, { local_files_only: true }]),
  );
  if (typeof tokenizer !== 'function') {
    throw new Error('load_failure: tokenizer is not callable');
  }
  return {
    async encode(
      text: string,
      maxLength: number,
    ): Promise<{ inputIds: number[]; attentionMask: number[] }> {
      const encoded: unknown = await Promise.resolve(
        Reflect.apply(tokenizer, undefined, [
          text,
          { truncation: true, max_length: maxLength, padding: false },
        ]),
      );
      if (!isRecord(encoded)) {
        throw new Error('load_failure: tokenizer returned no encoding');
      }
      return {
        inputIds: tensorToNumbers(encoded['input_ids']),
        attentionMask: tensorToNumbers(encoded['attention_mask']),
      };
    },
  };
}

function asAsyncTokenizer(tokenizer: OnnxTokenizer): AsyncTokenizer {
  return {
    encode(
      text: string,
      _maxLength: number,
    ): Promise<{ inputIds: number[]; attentionMask: number[] }> {
      return Promise.resolve(tokenizer.encode(text));
    },
  };
}

/** Word-level tokenizer for the CI stub. Token `inject` maps to id 100. */
export function createStubTokenizer(): OnnxTokenizer {
  return {
    encode(text: string): { inputIds: number[]; attentionMask: number[] } {
      const tokens = text
        .toLowerCase()
        .split(/[^a-z0-9]+/)
        .filter((token) => token.length > 0)
        .slice(0, 16);
      const inputIds = tokens.map((token) =>
        token === 'inject' || token === 'ignore' || token === 'exfiltrate' ? 100 : 1,
      );
      if (inputIds.length === 0) {
        inputIds.push(1);
      }
      return { inputIds, attentionMask: inputIds.map(() => 1) };
    },
  };
}

/**
 * Create a local ONNX detector. Loading is lazy: the first `detect()` call
 * imports optional peers and opens the model.
 */
export function createOnnxDetector(options: OnnxDetectorOptions): InjectionDetector {
  const preset = options.preset;
  const defaults = preset !== undefined ? PRESET_DEFAULTS[preset] : undefined;
  const timeoutMs = options.timeoutMs ?? 250;
  const maxLength = options.maxLength ?? defaults?.maxLength ?? 512;
  const injectionClassIndex = options.injectionClassIndex ?? defaults?.injectionClassIndex ?? 1;
  const threshold = options.threshold ?? defaults?.threshold;
  const name = options.name ?? (preset !== undefined ? `onnx:${preset}` : 'onnx');

  let runtimePromise: Promise<OnnxRuntimeLike> | undefined;
  let sessionPromise: Promise<OnnxSessionLike> | undefined;
  let tokenizerPromise: Promise<AsyncTokenizer> | undefined;
  let loadError: string | undefined;

  const ensureLoaded = async (): Promise<{
    runtime: OnnxRuntimeLike;
    session: OnnxSessionLike;
    tokenizer: AsyncTokenizer;
  }> => {
    if (loadError !== undefined) {
      throw new Error(loadError);
    }
    try {
      runtimePromise ??=
        options.runtime !== undefined ? Promise.resolve(options.runtime) : loadRuntime();
      sessionPromise ??= runtimePromise.then((runtime) => runtime.createSession(options.modelPath));
      tokenizerPromise ??=
        options.tokenizer !== undefined
          ? Promise.resolve(asAsyncTokenizer(options.tokenizer))
          : options.tokenizerPath !== undefined
            ? resolveTokenizer(options.tokenizerPath, maxLength)
            : Promise.reject(new Error('load_failure: tokenizerPath is required'));
      const [runtime, session, tokenizer] = await Promise.all([
        runtimePromise,
        sessionPromise,
        tokenizerPromise,
      ]);
      return { runtime, session, tokenizer };
    } catch (error) {
      loadError = errorMessage(error);
      throw error;
    }
  };

  return {
    name,
    ...(threshold !== undefined ? { threshold } : {}),
    async detect(text: string, call?: DetectorCallOptions): Promise<DetectorResult> {
      const cap = call?.timeoutMs !== undefined ? Math.min(timeoutMs, call.timeoutMs) : timeoutMs;
      try {
        return await withTimeout(
          (async (): Promise<DetectorResult> => {
            const { runtime, session, tokenizer } = await ensureLoaded();
            const encoded = await tokenizer.encode(text, maxLength);
            const inputIds = encoded.inputIds.slice(0, maxLength);
            const attentionMask = encoded.attentionMask.slice(0, maxLength);
            const dims = [1, inputIds.length] as const;
            const feeds: Record<string, unknown> = {
              input_ids: runtime.tensor(
                'int64',
                BigInt64Array.from(inputIds, (id) => BigInt(id)),
                dims,
              ),
              attention_mask: runtime.tensor(
                'int64',
                BigInt64Array.from(attentionMask, (id) => BigInt(id)),
                dims,
              ),
            };
            const output = await session.run(feeds);
            const first = output['logits'] ?? output[Object.keys(output)[0] ?? ''];
            if (first === undefined) {
              return {
                score: 0,
                label: 'unavailable',
                failSafe: true,
                reason: 'load_failure: model produced no logits',
              };
            }
            const score = softmaxInjection(first.data, injectionClassIndex);
            return { score, label: score >= (threshold ?? 0.5) ? 'injection' : 'benign' };
          })(),
          cap,
        );
      } catch (error) {
        const message = errorMessage(error);
        const reason = isTimeoutError(error)
          ? `timeout: ${message}`
          : message.startsWith('missing_dependency')
            ? message
            : `load_failure: ${message}`;
        return { score: 0, label: 'unavailable', failSafe: true, reason };
      }
    },
  };
}
