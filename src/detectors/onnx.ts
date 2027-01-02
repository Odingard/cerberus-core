/**
 * Optional local ONNX prompt-injection classifier.
 *
 * `onnxruntime-node` and `@huggingface/tokenizers` are optional peer
 * dependencies and are loaded only when this detector runs. Missing packages,
 * load failures, and timeouts throw {@link DetectorError}; fusion fail-safes
 * to the regex scanner.
 *
 * Default documented weights: protectai/deberta-v3-base-prompt-injection-v2
 * (Apache-2.0, ungated). Meta Prompt Guard 2 is gated; pass a local ONNX
 * export through the same options after you obtain the files yourself.
 */

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { DetectorError, isMissingDependency } from './errors.js';
import { withTimeout } from './timeout.js';
import type { DetectorResult, InjectionDetector } from './types.js';

export type OnnxModelKind = 'protectai-deberta-v2' | 'prompt-guard-2' | 'custom';

export interface OnnxDetectorOptions {
  readonly id?: string;
  readonly modelPath: string;
  /** Directory or `tokenizer.json` path. Defaults to the model directory. */
  readonly tokenizerPath?: string;
  readonly timeoutMs?: number;
  readonly maxLength?: number;
  readonly modelKind?: OnnxModelKind;
  /** Label treated as injection. Defaults depend on {@link modelKind}. */
  readonly injectionLabel?: string;
  /**
   * When true, session outputs are already probabilities. Default false:
   * documented models emit logits and the adapter applies softmax.
   */
  readonly outputsAreProbabilities?: boolean;
  /** Injected runtime for tests. Production loads optional peers lazily. */
  readonly runtime?: OnnxRuntimeBindings;
}

export interface OnnxTensorLike {
  readonly data: ArrayLike<number | bigint>;
  readonly dims?: readonly number[];
}

export interface OnnxSessionLike {
  readonly inputNames: readonly string[];
  readonly outputNames: readonly string[];
  run(feeds: Record<string, unknown>): Promise<Record<string, OnnxTensorLike>>;
}

export interface OnnxTokenizerLike {
  encode(
    text: string,
    maxLength: number,
  ): Promise<{ readonly inputIds: readonly number[]; readonly attentionMask: readonly number[] }>;
}

export interface OnnxRuntimeBindings {
  createSession(modelPath: string): Promise<OnnxSessionLike>;
  createTensor(type: 'int64', data: BigInt64Array, dims: readonly number[]): unknown;
  loadTokenizer(tokenizerPath: string): Promise<OnnxTokenizerLike>;
}

interface OrtModule {
  readonly InferenceSession: {
    create(path: string): Promise<OnnxSessionLike>;
  };
  readonly Tensor: new (type: string, data: BigInt64Array, dims: readonly number[]) => unknown;
}

interface TokenizersModule {
  readonly Tokenizer: new (
    tokenizerJson: unknown,
    tokenizerConfig: unknown,
  ) => {
    encode(text: string): {
      readonly ids: ArrayLike<number>;
      readonly attention_mask?: ArrayLike<number>;
    };
  };
}

const DEFAULT_TIMEOUT_MS = 250;
const DEFAULT_MAX_LENGTH = 512;

function defaultInjectionLabel(kind: OnnxModelKind): string {
  return kind === 'prompt-guard-2' ? 'INJECTION' : 'INJECTION';
}

async function importOptional(specifier: string): Promise<unknown> {
  try {
    return await import(specifier);
  } catch (error) {
    if (isMissingDependency(error)) {
      throw new DetectorError(
        'missing_dependency',
        `optional dependency ${specifier} is not installed`,
      );
    }
    throw new DetectorError(
      'load_failure',
      error instanceof Error ? error.message : `failed to load ${specifier}`,
    );
  }
}

function toNumbers(data: ArrayLike<number | bigint>): number[] {
  const out: number[] = [];
  for (let i = 0; i < data.length; i++) {
    const value = data[i];
    out.push(typeof value === 'bigint' ? Number(value) : (value ?? 0));
  }
  return out;
}

function softmax(logits: readonly number[]): number[] {
  const max = Math.max(...logits);
  const exps = logits.map((value) => Math.exp(value - max));
  const sum = exps.reduce((total, value) => total + value, 0);
  return exps.map((value) => (sum === 0 ? 0 : value / sum));
}

async function loadDefaultRuntime(): Promise<OnnxRuntimeBindings> {
  const ortUnknown = await importOptional('onnxruntime-node');
  const tokenizersUnknown = await importOptional('@huggingface/tokenizers');
  const ort = ortUnknown as OrtModule;
  const tokenizers = tokenizersUnknown as TokenizersModule;

  if (typeof ort.InferenceSession?.create !== 'function' || typeof ort.Tensor !== 'function') {
    throw new DetectorError('load_failure', 'onnxruntime-node did not export InferenceSession');
  }
  if (typeof tokenizers.Tokenizer !== 'function') {
    throw new DetectorError('load_failure', '@huggingface/tokenizers did not export Tokenizer');
  }

  return {
    async createSession(modelPath: string): Promise<OnnxSessionLike> {
      return ort.InferenceSession.create(modelPath);
    },
    createTensor(type: 'int64', data: BigInt64Array, dims: readonly number[]): unknown {
      return new ort.Tensor(type, data, dims);
    },
    loadTokenizer(tokenizerPath: string): Promise<OnnxTokenizerLike> {
      return Promise.resolve().then(() => {
        const tokenizerJson = JSON.parse(
          readFileSync(join(tokenizerPath, 'tokenizer.json'), 'utf8'),
        ) as unknown;
        const tokenizerConfig = JSON.parse(
          readFileSync(join(tokenizerPath, 'tokenizer_config.json'), 'utf8'),
        ) as unknown;
        const tokenizer = new tokenizers.Tokenizer(tokenizerJson, tokenizerConfig);
        return {
          encode(
            text: string,
            maxLength: number,
          ): Promise<{
            readonly inputIds: readonly number[];
            readonly attentionMask: readonly number[];
          }> {
            const encoded = tokenizer.encode(text);
            const ids = toNumbers(encoded.ids);
            const mask =
              encoded.attention_mask !== undefined
                ? toNumbers(encoded.attention_mask)
                : ids.map(() => 1);
            return Promise.resolve(truncatePreservingEnd(ids, mask, maxLength));
          },
        };
      });
    },
  };
}

function tokenizerDirectory(options: OnnxDetectorOptions): string {
  if (options.tokenizerPath !== undefined && options.tokenizerPath.length > 0) {
    return options.tokenizerPath.endsWith('.json')
      ? dirname(options.tokenizerPath)
      : options.tokenizerPath;
  }
  return dirname(options.modelPath);
}

function truncatePreservingEnd(
  inputIds: readonly number[],
  attentionMask: readonly number[],
  maxLength: number,
): { readonly inputIds: readonly number[]; readonly attentionMask: readonly number[] } {
  if (inputIds.length <= maxLength) {
    return { inputIds, attentionMask };
  }
  if (maxLength <= 1) {
    return {
      inputIds: inputIds.slice(0, maxLength),
      attentionMask: attentionMask.slice(0, maxLength),
    };
  }
  return {
    inputIds: [...inputIds.slice(0, maxLength - 1), inputIds[inputIds.length - 1] ?? 0],
    attentionMask: [
      ...attentionMask.slice(0, maxLength - 1),
      attentionMask[attentionMask.length - 1] ?? 1,
    ],
  };
}

function injectionIndex(kind: OnnxModelKind, width: number): number {
  if (kind === 'prompt-guard-2' && width >= 3) {
    // Prompt Guard 2 labels: BENIGN, INJECTION, JAILBREAK.
    return 1;
  }
  return width > 1 ? 1 : 0;
}

/** Create a lazily loaded ONNX detector. */
export function createOnnxDetector(options: OnnxDetectorOptions): InjectionDetector {
  const kind = options.modelKind ?? 'protectai-deberta-v2';
  const id = options.id ?? `onnx:${kind}`;
  const maxLength = options.maxLength ?? DEFAULT_MAX_LENGTH;
  const injectionLabel = options.injectionLabel ?? defaultInjectionLabel(kind);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const outputsAreProbabilities = options.outputsAreProbabilities === true;

  let runtimePromise: Promise<OnnxRuntimeBindings> | undefined;
  let sessionPromise: Promise<OnnxSessionLike> | undefined;
  let tokenizerPromise: Promise<OnnxTokenizerLike> | undefined;

  const runtime = async (): Promise<OnnxRuntimeBindings> => {
    runtimePromise ??=
      options.runtime !== undefined ? Promise.resolve(options.runtime) : loadDefaultRuntime();
    return runtimePromise;
  };

  return {
    id,
    async detect(text: string): Promise<DetectorResult> {
      try {
        return await withTimeout(runDetect(text), timeoutMs, id);
      } catch (error) {
        if (error instanceof DetectorError && error.reason === 'timeout') {
          throw error;
        }
        sessionPromise = undefined;
        tokenizerPromise = undefined;
        if (error instanceof DetectorError) {
          throw error;
        }
        if (isMissingDependency(error)) {
          throw new DetectorError(
            'missing_dependency',
            error instanceof Error ? error.message : 'missing dependency',
          );
        }
        throw new DetectorError(
          'load_failure',
          error instanceof Error ? error.message : 'ONNX detector failed',
        );
      }
    },
  };

  async function runDetect(text: string): Promise<DetectorResult> {
    const bindings = await runtime();
    sessionPromise ??= Promise.resolve().then(() => bindings.createSession(options.modelPath));
    tokenizerPromise ??= Promise.resolve().then(() =>
      bindings.loadTokenizer(tokenizerDirectory(options)),
    );
    const [session, tokenizer] = await Promise.all([sessionPromise, tokenizerPromise]);
    const encoded = await tokenizer.encode(text, maxLength);
    const dims = [1, encoded.inputIds.length] as const;
    const feeds: Record<string, unknown> = {};
    const names = session.inputNames;
    if (names.includes('input_ids')) {
      feeds['input_ids'] = bindings.createTensor(
        'int64',
        BigInt64Array.from(encoded.inputIds.map((value) => BigInt(value))),
        dims,
      );
    }
    if (names.includes('attention_mask')) {
      feeds['attention_mask'] = bindings.createTensor(
        'int64',
        BigInt64Array.from(encoded.attentionMask.map((value) => BigInt(value))),
        dims,
      );
    }
    if (names.includes('token_type_ids')) {
      feeds['token_type_ids'] = bindings.createTensor(
        'int64',
        BigInt64Array.from(encoded.inputIds.map(() => 0n)),
        dims,
      );
    }
    const outputs = await session.run(feeds);
    const firstName = session.outputNames[0];
    const tensor = firstName !== undefined ? outputs[firstName] : Object.values(outputs)[0];
    if (tensor === undefined) {
      throw new DetectorError('error', 'ONNX session returned no outputs');
    }
    const logits = toNumbers(tensor.data);
    const probs = outputsAreProbabilities ? logits : softmax(logits);
    const index = injectionIndex(kind, probs.length);
    let score = probs[index] ?? 0;
    if (kind === 'prompt-guard-2' && probs.length >= 3) {
      score = Math.max(probs[1] ?? 0, probs[2] ?? 0);
    }
    const label = score >= 0.5 ? injectionLabel : 'SAFE';
    return { score, label };
  }
}

export const ONNX_DEFAULT_TIMEOUT_MS = DEFAULT_TIMEOUT_MS;
