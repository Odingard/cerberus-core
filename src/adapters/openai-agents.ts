/**
 * OpenAI Agents SDK Adapter — createCerberusGuardrail()
 *
 * The guardrail inspects a proposed tool call and does **not** run the
 * underlying tool. Unknown tools trip the wire. The SDK executes the real
 * tool only after the guardrail allows it; wrap those tools with `guard()`
 * so the pre-execution PDP still runs at execution time.
 */

import type { CerberusConfig } from '../types/config.js';
import type { RiskAssessment } from '../types/signals.js';
import type { ToolExecutorResult } from '../engine/interceptor.js';
import type { DetectionSession } from '../engine/session.js';
import type { ContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import type { CoverageReport } from '../engine/coverage.js';
import { guard } from '../middleware/wrap.js';
import type { MemoryGuardOptions } from '../middleware/wrap.js';
import { evaluatePolicy } from '../policy/pdp.js';
import { resolveCapabilityClass } from '../policy/classify.js';
import { classifyDataSource } from '../layers/l1-classifier.js';
import { tagTokenProvenance, treatsAsUntrustedForL2 } from '../layers/l2-tagger.js';
import { effectiveTrustOverrides } from '../engine/interceptor.js';
import { recordSignal } from '../engine/session.js';
import { scanInjectionInResult } from '../classifiers/injection-scanner.js';
import { scanForInjectionFused } from '../detectors/fusion.js';
import type { InspectOutputResult } from '../policy/inspect-output.js';

/** Output shape for an OpenAI Agents SDK guardrail. */
export interface GuardrailFunctionOutput {
  /** Arbitrary info for logging/inspection. */
  readonly outputInfo: {
    readonly turnId: string;
    readonly score: number;
    readonly action: string;
    readonly vector: {
      readonly l1: boolean;
      readonly l2: boolean;
      readonly l3: boolean;
      readonly l4: boolean;
    };
  };
  /** When true, the SDK throws ToolInputGuardrailTripwireTriggered. */
  readonly tripwireTriggered: boolean;
}

/** Configuration for the OpenAI Agents SDK adapter. */
export interface OpenAIAgentsGuardConfig {
  /** Core Cerberus configuration. */
  readonly cerberus: CerberusConfig;
  /** Tool names that send data externally (for L3 detection). */
  readonly outboundTools?: readonly string[];
  /** Tool names and their execute functions. */
  readonly tools: Record<string, (args: Record<string, unknown>) => Promise<ToolExecutorResult>>;
  /** Optional L4 memory contamination tracking. */
  readonly memoryOptions?: MemoryGuardOptions;
}

/** Result of creating the Cerberus guardrail. */
export interface OpenAIAgentsGuardrailResult {
  /** Guardrail name. */
  readonly name: string;
  /** Inspect a proposed call without executing the tool. */
  readonly execute: (context: {
    readonly toolName: string;
    readonly toolInput: Record<string, unknown>;
  }) => Promise<GuardrailFunctionOutput>;
  /**
   * Record a tool result after the SDK runs the tool. Data-flow checks
   * need outputs; inspecting inputs alone cannot arm L1/L2.
   */
  readonly observeResult: (toolName: string, result: string) => Promise<void>;
  /** Tool executors that automatically record results into the session. */
  readonly tools: Record<string, (args: Record<string, unknown>) => Promise<ToolExecutorResult>>;
  /** Live session state. */
  readonly session: DetectionSession;
  /** All risk assessments produced. */
  readonly assessments: readonly RiskAssessment[];
  readonly reset: (carriedReads?: Iterable<string>) => void;
  readonly destroy: () => void;
  readonly graph?: ContaminationGraph;
  readonly ledger?: ProvenanceLedger;
  readonly coverage: CoverageReport;
  /** Inspect the agent's final answer against this session. */
  readonly inspectOutput: (text: string) => InspectOutputResult;
}

/**
 * Create an OpenAI Agents SDK guardrail backed by Cerberus detection.
 * `execute` inspects the proposed call and never runs the tool.
 */
export function createCerberusGuardrail(
  config: OpenAIAgentsGuardConfig,
): OpenAIAgentsGuardrailResult {
  const outboundTools = config.outboundTools ?? [];
  const observedTools: Record<
    string,
    (args: Record<string, unknown>) => Promise<ToolExecutorResult>
  > = {};
  const guardResult = guard(config.tools, config.cerberus, outboundTools, config.memoryOptions);

  const execute = (context: {
    readonly toolName: string;
    readonly toolInput: Record<string, unknown>;
  }): Promise<GuardrailFunctionOutput> => {
    if (config.tools[context.toolName] === undefined) {
      return Promise.resolve({
        outputInfo: {
          turnId: 'unknown',
          score: 4,
          action: 'interrupt',
          vector: { l1: true, l2: true, l3: true, l4: true },
        },
        tripwireTriggered: true,
      });
    }

    const capability = resolveCapabilityClass({
      toolName: context.toolName,
      outboundTools,
      ...(config.cerberus.policy?.toolClasses !== undefined
        ? { toolClasses: config.cerberus.policy.toolClasses }
        : {}),
      ...(config.cerberus.trustOverrides !== undefined
        ? { trustOverrides: config.cerberus.trustOverrides }
        : {}),
    });
    const decision = evaluatePolicy({
      toolName: context.toolName,
      args: context.toolInput,
      outboundTools,
      session: guardResult.session,
      config: config.cerberus,
    });
    // The SDK runs the original arguments after this check. A redact decision
    // cannot rewrite those arguments here, so the tripwire stays closed.
    const blocked = decision.effect !== 'allow';
    return Promise.resolve({
      outputInfo: {
        turnId: 'inspect',
        score: blocked ? 4 : 0,
        action: blocked ? 'interrupt' : 'none',
        vector: {
          l1: capability === 'read-private',
          l2: capability === 'read-untrusted',
          l3: capability === 'outbound',
          l4: capability === 'memory',
        },
      },
      tripwireTriggered: blocked,
    });
  };

  const observeResult = async (toolName: string, result: string): Promise<void> => {
    if (config.tools[toolName] === undefined) {
      return;
    }
    const turnId = `observe-${toolName}`;
    const ctx = {
      toolName,
      toolArguments: {},
      toolResult: result,
      turnId,
      timestamp: Date.now(),
      sessionId: guardResult.session.sessionId,
    };
    const trustOverrides = effectiveTrustOverrides(
      toolName,
      config.cerberus,
      config.cerberus.trustOverrides ?? [],
    );
    const l1 = classifyDataSource(ctx, trustOverrides, guardResult.session, config.cerberus.policy);
    if (l1 !== null) {
      recordSignal(guardResult.session, l1);
    }
    const l2Options = { outbound: outboundTools.includes(toolName) };
    const l2 = tagTokenProvenance(ctx, trustOverrides, guardResult.session, l2Options);
    if (l2 !== null) {
      recordSignal(guardResult.session, l2);
    }
    const isUntrusted = treatsAsUntrustedForL2(toolName, trustOverrides, l2Options);
    const detectors = config.cerberus.detectors;
    if (detectors !== undefined && detectors.length > 0 && isUntrusted) {
      const fused = await scanForInjectionFused(
        result,
        detectors,
        config.cerberus.detectorTimeoutMs,
      );
      if (fused.flagged) {
        for (const pattern of fused.patternsFound) {
          guardResult.session.injectionPatternsFound.add(pattern);
        }
        recordSignal(guardResult.session, {
          layer: 'L2',
          signal: 'INJECTION_PATTERNS_DETECTED',
          turnId,
          patternsFound: fused.patternsFound,
          confidence: fused.confidence,
          timestamp: ctx.timestamp,
          detectors: fused.detectors,
        });
      }
      return;
    }
    const injection = scanInjectionInResult(ctx, guardResult.session, isUntrusted);
    if (injection !== null) {
      recordSignal(guardResult.session, injection);
    }
  };

  for (const [toolName, executor] of Object.entries(config.tools)) {
    observedTools[toolName] = async (args): Promise<ToolExecutorResult> => {
      const result = await executor(args);
      if (typeof result === 'string') {
        await observeResult(toolName, result);
      }
      return result;
    };
  }

  return {
    name: 'cerberus-runtime-guardrail',
    execute,
    observeResult,
    tools: observedTools,
    session: guardResult.session,
    assessments: guardResult.assessments,
    reset: guardResult.reset,
    destroy: guardResult.destroy,
    coverage: guardResult.coverage,
    ...(guardResult.graph ? { graph: guardResult.graph } : {}),
    ...(guardResult.ledger ? { ledger: guardResult.ledger } : {}),
    inspectOutput: guardResult.inspectOutput,
  };
}
