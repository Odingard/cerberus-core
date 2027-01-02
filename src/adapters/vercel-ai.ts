/**
 * Vercel AI SDK Adapter — guardVercelAI()
 *
 * Wraps Vercel AI SDK tool execute functions with the Cerberus detection
 * pipeline. Returns wrapped tool definitions that can be used directly
 * with generateText() / streamText().
 *
 * Uses structural interfaces (duck typing) — no hard dependency on 'ai'.
 *
 * Depends on: src/middleware/wrap.ts
 */

import { AsyncLocalStorage } from 'node:async_hooks';
import type { CerberusConfig } from '../types/config.js';
import type { RiskAssessment } from '../types/signals.js';
import type { ToolExecutorResult } from '../engine/interceptor.js';
import type { DetectionSession } from '../engine/session.js';
import type { ContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import type { CoverageReport } from '../engine/coverage.js';
import { guard } from '../middleware/wrap.js';
import type { MemoryGuardOptions } from '../middleware/wrap.js';
import { withFrameworkToolDefinitions } from '../policy/framework-definitions.js';
import type {
  FinalOutputAudit,
  InspectFinalOutputResult,
  InspectOutputOptions,
  InspectOutputResult,
} from '../policy/inspect-output.js';
import { createStreamChunkDecoder, type FinalOutputStream } from '../policy/final-output-stream.js';
import { shouldInterruptOutcome } from './block.js';

/**
 * Minimal structural interface for a Vercel AI SDK tool.
 * Matches the shape returned by ai.tool().
 */
export interface VercelAITool {
  readonly description?: string;
  readonly parameters?: unknown;
  readonly execute?: (args: Record<string, unknown>) => Promise<ToolExecutorResult>;
}

/** A named map of Vercel AI tools, as used by generateText(). */
export type VercelAIToolMap = Record<string, VercelAITool>;

/** Configuration for the Vercel AI SDK adapter. */
export interface VercelAIGuardConfig {
  /** Core Cerberus configuration. */
  readonly cerberus: CerberusConfig;
  /** Tool names that send data externally (for L3 detection). */
  readonly outboundTools?: readonly string[];
  /** Optional L4 memory contamination tracking. */
  readonly memoryOptions?: MemoryGuardOptions;
}

/** Result of wrapping Vercel AI tools with Cerberus detection. */
export interface VercelAIGuardResult {
  /** Wrapped tool map — use this in generateText({ tools }) in place of originals. */
  readonly tools: VercelAIToolMap;
  /** Live session state. */
  readonly session: DetectionSession;
  /** All risk assessments produced. */
  readonly assessments: readonly RiskAssessment[];
  /**
   * Reset session state and assessments (graph/ledger persist; sessionId
   * rotates). `carriedReads` (optional) is the cross-session carry-channel
   * hand-off (Spec B): node IDs carried across the reset that seed the rotated
   * scope's observed reads so post-reset writes anchor the carried deps.
   */
  readonly reset: (carriedReads?: Iterable<string>) => void;
  /** Tear down resources. */
  readonly destroy: () => void;
  /** Contamination graph (present when memoryTracking is enabled). */
  readonly graph?: ContaminationGraph;
  /** Provenance ledger (present when memoryTracking is enabled). */
  readonly ledger?: ProvenanceLedger;
  /**
   * Tool coverage report for the underlying guard() invocation: per-tool
   * L1/L3/L4 coverage, tools declared in config but never wrapped (their
   * protection silently never runs), and wrapped tools left at default
   * `unknown` trust. Assert on `coverage.hasUnwrappedDeclarations` in
   * deployment checks.
   */
  readonly coverage: CoverageReport;
  /** Inspect the agent's final answer against this session. */
  readonly inspectOutput: (text: string) => InspectOutputResult;
  /** Inspect the agent's final answer with block, strip, or mask mode. */
  readonly inspectFinalOutput: (
    text: string,
    options?: InspectOutputOptions,
  ) => InspectFinalOutputResult;
  /** Alias for {@link VercelAIGuardResult.inspectFinalOutput}. */
  readonly guardResponse: (
    text: string,
    options?: InspectOutputOptions,
  ) => InspectFinalOutputResult;
  /** Chunked inspector that holds a URL split across stream chunks. */
  readonly createFinalOutputStream: (options?: InspectOutputOptions) => FinalOutputStream;
  /**
   * Inspect a `streamText` (or similar) chunk stream. Incomplete URLs are
   * held until the next chunk or stream end.
   */
  readonly guardTextStream: (
    source: AsyncIterable<unknown> | ReadableStream<Uint8Array | string> | Iterable<unknown>,
    options?: InspectOutputOptions,
  ) => AsyncGenerator<string, InspectFinalOutputResult, void>;
  /** Audit record for the most recent final-answer inspection. */
  readonly getLastFinalOutputAudit: () => FinalOutputAudit | undefined;
}

/**
 * Wrap Vercel AI SDK tools with Cerberus detection middleware.
 *
 * @example
 * ```typescript
 * import { guardVercelAI } from '@cerberus-ai/core';
 * import { generateText } from 'ai';
 *
 * const guarded = guardVercelAI(myTools, {
 *   cerberus: { alertMode: 'interrupt', threshold: 3 },
 *   outboundTools: ['sendEmail'],
 * });
 *
 * const result = await generateText({
 *   model: openai('gpt-4o'),
 *   tools: guarded.tools,
 *   prompt: 'Do something',
 * });
 * ```
 */
export function guardVercelAI(
  tools: VercelAIToolMap,
  config: VercelAIGuardConfig,
): VercelAIGuardResult {
  // Build executor map from tools that have execute functions
  const live = new AsyncLocalStorage<{ raw?: ToolExecutorResult }>();
  const executors: Record<string, (args: Record<string, unknown>) => Promise<ToolExecutorResult>> =
    {};
  for (const [name, tool] of Object.entries(tools)) {
    if (tool.execute) {
      const execute = tool.execute;
      executors[name] = async (args): Promise<ToolExecutorResult> => {
        const raw = await execute(args);
        const store = live.getStore();
        if (store !== undefined) {
          store.raw = raw;
        }
        return raw;
      };
    }
  }

  const outboundTools = config.outboundTools ?? [];
  const cerberus = withFrameworkToolDefinitions(
    config.cerberus,
    Object.entries(tools).map(([name, tool]) => ({
      name,
      ...(tool.parameters !== undefined ? { parameters: tool.parameters } : {}),
      ...(tool.description !== undefined ? { description: tool.description } : {}),
    })),
    outboundTools,
  );

  // Delegate to core guard()
  const guardResult = guard(executors, cerberus, outboundTools, config.memoryOptions);

  // Reconstruct tool map with wrapped execute functions
  const wrappedTools: VercelAIToolMap = {};
  for (const [name, tool] of Object.entries(tools)) {
    if (tool.execute && guardResult.executors[name]) {
      wrappedTools[name] = {
        ...(tool.description !== undefined ? { description: tool.description } : {}),
        ...(tool.parameters !== undefined ? { parameters: tool.parameters } : {}),
        execute: (args: Record<string, unknown>): Promise<ToolExecutorResult> =>
          live.run({}, () =>
            guardResult.runCall(async () => {
              const executor = guardResult.executors[name];
              if (executor === undefined) {
                throw new Error(`[Cerberus] missing Vercel executor for ${name}`);
              }
              const result = await executor(args);
              const outcome = guardResult.getCallOutcome();
              if (
                outcome?.blocked === true &&
                !shouldInterruptOutcome(outcome, outboundTools.includes(name))
              ) {
                return live.getStore()?.raw ?? result;
              }
              return result;
            }),
          ),
      };
    } else {
      // Tools without execute are passed through unchanged
      wrappedTools[name] = tool;
    }
  }

  return {
    tools: wrappedTools,
    session: guardResult.session,
    assessments: guardResult.assessments,
    reset: guardResult.reset,
    destroy: guardResult.destroy,
    coverage: guardResult.coverage,
    ...(guardResult.graph ? { graph: guardResult.graph } : {}),
    ...(guardResult.ledger ? { ledger: guardResult.ledger } : {}),
    inspectOutput: guardResult.inspectOutput,
    inspectFinalOutput: guardResult.inspectFinalOutput,
    guardResponse: guardResult.guardResponse,
    createFinalOutputStream: guardResult.createFinalOutputStream,
    guardTextStream: (
      source: AsyncIterable<unknown> | ReadableStream<Uint8Array | string> | Iterable<unknown>,
      options?: InspectOutputOptions,
    ): AsyncGenerator<string, InspectFinalOutputResult, void> => {
      const stream = guardResult.createFinalOutputStream(options);
      return (async function* guarded(): AsyncGenerator<string, InspectFinalOutputResult, void> {
        const decoder = createStreamChunkDecoder();
        const pushChunk = (chunk: unknown): string => stream.push(decoder.decode(chunk));
        if (typeof source === 'object' && source !== null && 'getReader' in source) {
          const reader = source.getReader();
          try {
            let finished = false;
            while (!finished) {
              const { done, value } = await reader.read();
              if (done) {
                finished = true;
              } else {
                const out = pushChunk(value);
                if (out.length > 0) {
                  yield out;
                }
              }
            }
          } finally {
            reader.releaseLock();
          }
        } else if (
          typeof source === 'object' &&
          source !== null &&
          Symbol.asyncIterator in source
        ) {
          for await (const chunk of source) {
            const out = pushChunk(chunk);
            if (out.length > 0) {
              yield out;
            }
          }
        } else {
          for (const chunk of source) {
            const out = pushChunk(chunk);
            if (out.length > 0) {
              yield out;
            }
          }
        }
        const decodedTail = decoder.flush();
        if (decodedTail.length > 0) {
          const decodedOut = stream.push(decodedTail);
          if (decodedOut.length > 0) {
            yield decodedOut;
          }
        }
        const tail = stream.flush();
        if (tail.length > 0) {
          yield tail;
        }
        return stream.result();
      })();
    },
    getLastFinalOutputAudit: guardResult.getLastFinalOutputAudit,
  };
}
