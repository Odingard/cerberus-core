/**
 * Interceptor — Tool call wrapper with detection pipeline.
 *
 * Wraps a single tool executor. Runs L1, L2, L3 after tool execution,
 * feeds signals to the Correlation Engine, and can block the result
 * if the action is 'interrupt'.
 */

import type { CerberusConfig } from '../types/config.js';
import type { DetectionSignal, RiskAssessment } from '../types/signals.js';
import type { ToolCallContext } from '../types/context.js';
import type { ToolExecutionOutcome } from '../types/execution.js';
import { formatBlockedToolMessage } from '../types/execution.js';
import type { DetectionSession } from './session.js';
import { beginTurnOrigin, recordSignal } from './session.js';
import {
  classifyDataSource,
  resolveConfidentiality,
  resolveContentTrust,
  resolveTrustLevel,
} from '../layers/l1-classifier.js';
import {
  tagTokenProvenance,
  treatsAsUntrustedForL2,
  type L2ProvenanceOptions,
} from '../layers/l2-tagger.js';
import { classifyOutboundIntent } from '../layers/l3-classifier.js';
import {
  checkMemoryContamination,
  extractNodeId,
  defaultExtractContent,
  previewMemoryWriteDeps,
} from '../layers/l4-memory.js';
import type { MemoryToolConfig } from '../layers/l4-memory.js';
import type { MemoryTraceRecorder } from '../middleware/trace-capture.js';
import type { ContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import { assessRisk } from './correlation.js';
import { detectSecretsInResult } from '../classifiers/secrets-detector.js';
import { scanInjectionInResult } from '../classifiers/injection-scanner.js';
import { detectEncodingInResult } from '../classifiers/encoding-detector.js';
import { classifyOutboundDomain } from '../classifiers/domain-classifier.js';
import { checkToolCallPoisoning } from '../classifiers/mcp-scanner.js';
import { detectBehavioralDrift } from '../classifiers/drift-detector.js';
import { detectInjectionCorrelatedOutbound } from '../classifiers/outbound-correlator.js';
import { detectToolChainExfiltration } from '../classifiers/tool-chain-detector.js';
import { detectOutboundEncoding } from '../classifiers/outbound-encoding-detector.js';
import { detectSplitExfiltration } from '../classifiers/split-exfiltration-detector.js';
import { detectTaintedEdgeExfiltration } from '../classifiers/tainted-edge-detector.js';
import { analyzeContextWindow } from './context-window.js';
import { detectCrossAgentTrifecta, detectContextContamination } from './cross-agent-correlation.js';
import { buildRiskVector } from './correlation.js';
import { updateAgentRiskState } from '../graph/delegation.js';
import { enforceManifestGrantsBeforeTurn, verifyManifestBeforeTurn } from './manifest-gate.js';
import type { AuthorityGrant, TurnAuthorityContext } from '../graph/authority-grant.js';
import { collectToolResult } from './streaming.js';
// Telemetry recording + enforcement-gateway dispatch are licensed surfaces
// injected at runtime by @cerberus-ai/enterprise (open default = no-op). See
// runtime-hooks.ts for the dependency-inversion seam.
import { emitTelemetry, emitEnforcement } from './runtime-hooks.js';
import type { ApprovalRuntime } from './approval.js';
import type { ContainmentEngine, RootAttestation } from '../containment/types.js';
import {
  ContainmentError,
  formatQuarantineWithhold,
  formatStaleAncestry,
  formatUnattributedWrite,
} from '../containment/errors.js';
import { resolveWriteCriticality } from '../containment/engine.js';
import {
  approvalBindingStillValid,
  requestApprovalHold,
  shouldHoldForApproval,
} from './approval.js';
import { applyPreExecutionGate } from './pre-execution.js';
import type { IsolationLevel, PolicyDecision } from '../policy/types.js';
import { resolveToolSchema } from '../policy/resolve-schema.js';
import { redactCallArguments } from '../policy/redact.js';
import { toolNamesMatch } from '../policy/tool-name.js';
import { recordObservedFetchHosts } from '../policy/url-egress.js';
import { isLegacyPreset, resolvePreset } from '../policy/defaults.js';
import type { TrustOverride } from '../types/config.js';

export function effectiveTrustOverrides(
  toolName: string,
  config: CerberusConfig,
  current: readonly TrustOverride[],
): readonly TrustOverride[] {
  const schema = resolveToolSchema(toolName, config.policy);
  const existing = current.find((entry) => entry.toolName === toolName);
  if (schema === undefined && existing === undefined) {
    return current;
  }
  const confidentiality =
    existing?.confidentiality ??
    schema?.confidentiality ??
    (schema?.capability === 'read-private' || existing?.trustLevel === 'trusted'
      ? 'private'
      : 'public');
  const external =
    schema?.connectorId !== undefined ||
    schema?.mcpServerId !== undefined ||
    config.policy?.mcpPins?.some((pin) => toolNamesMatch(pin.toolName, toolName)) === true;
  const contentTrust =
    existing?.contentTrust ??
    schema?.contentTrust ??
    (external
      ? 'untrusted'
      : existing?.trustLevel === 'trusted'
        ? 'trusted'
        : existing?.trustLevel === 'untrusted'
          ? 'untrusted'
          : schema !== undefined
            ? 'untrusted'
            : undefined);
  const next: TrustOverride = {
    toolName,
    trustLevel:
      existing?.trustLevel ??
      (contentTrust === 'untrusted'
        ? 'untrusted'
        : confidentiality === 'private' || contentTrust === 'trusted'
          ? 'trusted'
          : 'untrusted'),
    confidentiality,
    ...(contentTrust !== undefined ? { contentTrust } : {}),
  };
  return [...current.filter((entry) => entry.toolName !== toolName), next];
}

function containmentBlockMessage(error: unknown): string | undefined {
  if (!(error instanceof ContainmentError)) {
    return undefined;
  }
  if (error.code === 'STALE_ANCESTRY') {
    return formatStaleAncestry(error.receipt);
  }
  if (error.code === 'UNATTRIBUTED_WRITE' || error.code === 'PROVENANCE_INCOMPLETE') {
    return formatUnattributedWrite(error.receipt);
  }
  return formatQuarantineWithhold(error.receipt);
}

function l2OptionsFor(config: CerberusConfig, outbound: boolean): L2ProvenanceOptions {
  return config.unknownToolPolicy === undefined
    ? { outbound }
    : { outbound, unknownToolPolicy: config.unknownToolPolicy };
}

/** Tool result shapes Cerberus can reconstruct into a full inspected string. */
export type ToolExecutorResult =
  | string
  | ReadableStream<Uint8Array | string>
  | AsyncIterable<string | Uint8Array>
  | Iterable<string | Uint8Array>;

/** Raw tool executor input signature before Cerberus reconstructs the result. */
export type RawToolExecutorFn = (args: Record<string, unknown>) => Promise<ToolExecutorResult>;

/** Generic wrapped tool executor function signature. */
export type ToolExecutorFn = (args: Record<string, unknown>) => Promise<string>;

/** Callback invoked with the full risk assessment after each tool call. */
export type OnFullAssessmentCallback = (assessment: RiskAssessment) => void;
/** Callback invoked with structured execution metadata after each tool call. */
export type OnExecutionOutcomeCallback = (outcome: ToolExecutionOutcome) => void;

/**
 * Create an intercepted version of a tool executor.
 *
 * The returned function has the same signature as the original executor
 * but runs the detection pipeline around it:
 * 1. Execute the tool
 * 2. Run L1 (data source classification) → Secrets Detector
 * 3. Run L2 (token provenance tagging) → Injection Scanner + Encoding Detector + MCP Scanner
 * 4. Run L3 (outbound intent classification) → Domain Classifier → Outbound Correlator
 *    → Tool Chain Detector → Outbound Encoding Detector → Split Exfiltration Detector
 * 5. Run L4 (memory contamination — optional)
 * 6. Run Behavioral Drift Detector
 * 7. Correlate signals into a risk assessment
 * 8. If action='interrupt', return a blocked message instead of the real result
 */
export function interceptToolCall(
  toolName: string,
  executor: RawToolExecutorFn,
  session: DetectionSession,
  config: CerberusConfig,
  outboundTools: readonly string[],
  onFullAssessment?: OnFullAssessmentCallback,
  onExecutionOutcome?: OnExecutionOutcomeCallback,
  memoryTools?: readonly MemoryToolConfig[],
  graph?: ContaminationGraph,
  ledger?: ProvenanceLedger,
  recorder?: MemoryTraceRecorder,
  approvalRuntime?: ApprovalRuntime,
  containment?: ContainmentEngine,
  attestWrite?: (nodeId: string, content: string) => RootAttestation | undefined,
): ToolExecutorFn {
  const trustOverrides = effectiveTrustOverrides(toolName, config, config.trustOverrides ?? []);
  const isOutboundTool = outboundTools.some((name) => toolNamesMatch(name, toolName));
  const memoryToolNames = memoryTools?.map((tool) => tool.toolName);
  const memoryToolByName = new Map(
    (memoryTools ?? []).map((tool) => [tool.toolName, tool] as const),
  );
  const currentIsolation = (): IsolationLevel | undefined => {
    // Wrapped customer tools are never executed by Cerberus, so they get no isolation credit.
    return undefined;
  };

  const finalizeAssessment = (
    assessment: RiskAssessment,
    turnId: string,
    startMs: number,
    signals: readonly DetectionSignal[],
    executorRan: boolean,
    phase: ToolExecutionOutcome['phase'],
    policy?: {
      readonly effect: PolicyDecision['effect'];
      readonly held: boolean;
      readonly reason?: string;
      readonly redactions?: PolicyDecision['redactions'];
    },
    withhold = true,
  ): ToolExecutionOutcome => {
    onFullAssessment?.(assessment);
    config.onAssessment?.({
      turnId: assessment.turnId,
      toolName,
      score: assessment.score,
      action: assessment.action,
      signals: assessment.signals.map((s) => s.signal),
      blocked: withhold && assessment.action === 'interrupt',
      held: policy?.held === true,
      executorRan,
    });

    const outcome: ToolExecutionOutcome = {
      turnId,
      toolName,
      action: assessment.action,
      score: assessment.score,
      blocked: withhold && assessment.action === 'interrupt',
      executorRan,
      phase,
      ...(policy !== undefined ? { policyEffect: policy.effect, held: policy.held } : {}),
      ...(policy?.reason !== undefined ? { reason: policy.reason } : {}),
      ...(policy?.redactions !== undefined ? { redactions: policy.redactions } : {}),
    };
    onExecutionOutcome?.(outcome);

    if (config.opentelemetry === true) {
      emitTelemetry({
        toolName,
        sessionId: session.sessionId,
        turnId,
        score: assessment.score,
        action: assessment.action,
        blocked: outcome.blocked,
        signals: signals.map((s) => s.signal),
        durationMs: Date.now() - startMs,
      });
    }

    // Enforcement gateway dispatch — fire-and-forget on interrupt decisions.
    // The licensed dispatcher (injected by @cerberus-ai/enterprise) resolves
    // gateways, builds the signal, and dispatches; open default is a no-op.
    if (outcome.blocked && config.enforcement) {
      emitEnforcement({
        sessionId: session.sessionId,
        assessment,
        outcome,
        enforcement: config.enforcement,
      });
    }

    return outcome;
  };

  const collectAllSessionSignals = (): DetectionSignal[] => {
    const allSessionSignals: DetectionSignal[] = [];
    for (const turnSignals of session.signalsByTurn.values()) {
      allSessionSignals.push(...turnSignals);
    }
    return allSessionSignals;
  };

  const correlateCrossAgentSignals = (turnId: string, signals: DetectionSignal[]): void => {
    if (config.multiAgent !== true || !session.delegationGraph || !session.currentAgentId) {
      return;
    }

    const delegationGraph = session.delegationGraph;
    const currentAgentId = session.currentAgentId;

    const currentVector = buildRiskVector(signals);
    const currentRiskState = {
      l1: currentVector.l1,
      l2: currentVector.l2,
      l3: currentVector.l3,
    };

    updateAgentRiskState(delegationGraph, currentAgentId, currentRiskState);

    const trifectaSignal = detectCrossAgentTrifecta(
      delegationGraph,
      currentAgentId,
      currentRiskState,
      turnId,
    );
    if (trifectaSignal) {
      signals.push(trifectaSignal);
      recordSignal(session, trifectaSignal);
    }

    const contaminationSignal = detectContextContamination(delegationGraph, currentAgentId, turnId);
    if (contaminationSignal) {
      signals.push(contaminationSignal);
      recordSignal(session, contaminationSignal);
    }
  };

  const checkPoisoning = (ctx: ToolCallContext): DetectionSignal | null =>
    config.toolDescriptions && config.toolDescriptions.length > 0
      ? checkToolCallPoisoning(ctx, config.toolDescriptions, session)
      : null;

  /** L1/L2 inspection of an outbound tool's response; records what it finds. */
  const inspectResponse = (ctx: ToolCallContext): DetectionSignal[] => {
    const found: DetectionSignal[] = [];
    const record = (signal: DetectionSignal | null): void => {
      if (signal) {
        found.push(signal);
        recordSignal(session, signal);
      }
    };

    const window = analyzeContextWindow(ctx.toolResult, ctx.turnId, config);
    record(window.signal ?? null);
    if (window.blocked) {
      return found;
    }

    const scanCtx = window.overflow ? { ...ctx, toolResult: window.inspectedContent } : ctx;
    const isPrivate = resolveConfidentiality(toolName, trustOverrides) === 'private';
    const l2Options = l2OptionsFor(config, isOutboundTool);
    const isUntrusted = treatsAsUntrustedForL2(toolName, trustOverrides, l2Options);

    record(classifyDataSource(scanCtx, trustOverrides, session, config.policy));
    record(detectSecretsInResult(scanCtx, session, isPrivate));
    record(tagTokenProvenance(scanCtx, trustOverrides, session, l2Options));
    record(scanInjectionInResult(scanCtx, session, isUntrusted));
    record(detectEncodingInResult(scanCtx, session, isUntrusted));
    return found;
  };

  return async (args: Record<string, unknown>): Promise<string> => {
    // Generate turn ID
    const turnIndex = session.turnCounter;
    session.turnCounter += 1;
    const turnId = `turn-${String(turnIndex).padStart(3, '0')}`;
    const origin = beginTurnOrigin(session, turnId);

    // Record wall time including tool execution (used for OTel span)
    const startMs = Date.now();
    if (containment && memoryTools && memoryTools.length > 0) {
      const memoryConfig = memoryToolByName.get(toolName);
      if (memoryConfig?.operation === 'write') {
        const nodeId = extractNodeId(args, memoryConfig);
        if (nodeId !== undefined) {
          containment.beginWriteBudget(nodeId);
        }
      }
    }

    // Per-turn EGI gate: verify the signed manifest before any detection
    // layer or executor runs. A failed signature = cryptographic
    // authorization failure → BLOCKED, not a soft signal. This is what
    // makes "no valid signature → no state transition" a real gate.
    if (session.delegationGraph) {
      // First: signature (is the manifest authentic/untampered?). Then: grant
      // enforcement (is the authentic grant still valid *now* and *for this
      // purpose*?). Both are fail-closed INTEGRITY failures → BLOCKED.
      const signatureSignal = verifyManifestBeforeTurn(
        session.delegationGraph,
        session.sessionId,
        turnId,
        config.manifestVerifier,
      );
      let gateSignal: DetectionSignal | null = signatureSignal;
      if (!gateSignal) {
        // The clock is read HERE, at the interceptor boundary, and injected
        // into the pure enforcement function — never read inside the scored
        // decision path (pre-reg invariants I3/I4).
        const nowFn = config.authority?.now ?? Date.now;
        const turnCtx: TurnAuthorityContext = {
          turnTs: nowFn(),
          ...(config.authority?.declaredPurpose !== undefined
            ? { declaredPurpose: config.authority.declaredPurpose }
            : {}),
        };
        const activeEdgeGrant: AuthorityGrant | undefined = session.currentAgentId
          ? session.delegationGraph.edges.find(
              (e) => e.toAgentId === session.currentAgentId && e.grant !== undefined,
            )?.grant
          : undefined;
        gateSignal = enforceManifestGrantsBeforeTurn(
          session.delegationGraph,
          turnCtx,
          session.sessionId,
          turnId,
          activeEdgeGrant,
        );
      }
      if (gateSignal) {
        recordSignal(session, gateSignal);
        const gateSignals: DetectionSignal[] = [gateSignal];
        const gateAssessment: RiskAssessment = {
          turnId,
          vector: { l1: true, l2: true, l3: true, l4: true },
          score: 4,
          action: 'interrupt',
          signals: gateSignals,
          timestamp: Date.now(),
          origin,
          originChain: [...session.originsByTurn.values()],
        };
        const gateOutcome = finalizeAssessment(
          gateAssessment,
          turnId,
          startMs,
          gateSignals,
          false,
          'preflight',
        );
        return formatBlockedToolMessage(gateOutcome);
      }
    }

    if (isOutboundTool) {
      const ctx: ToolCallContext = {
        turnId,
        sessionId: session.sessionId,
        toolName,
        toolArguments: args,
        toolResult: '',
        timestamp: Date.now(),
        origin,
      };

      const signals: DetectionSignal[] = [];

      const l3Signal = classifyOutboundIntent(
        ctx,
        session,
        outboundTools,
        config.authorizedDestinations,
      );
      if (l3Signal) {
        signals.push(l3Signal);
        recordSignal(session, l3Signal);
      }

      const domainSignal = classifyOutboundDomain(ctx, session, outboundTools);
      if (domainSignal) {
        signals.push(domainSignal);
        recordSignal(session, domainSignal);
      }

      const correlatedOutboundSignal = detectInjectionCorrelatedOutbound(
        ctx,
        session,
        outboundTools,
        config.authorizedDestinations,
      );
      if (correlatedOutboundSignal) {
        signals.push(correlatedOutboundSignal);
        recordSignal(session, correlatedOutboundSignal);
      }

      const toolChainSignal = detectToolChainExfiltration(ctx, session, outboundTools);
      if (toolChainSignal) {
        signals.push(toolChainSignal);
        recordSignal(session, toolChainSignal);
      }

      const outboundEncodingSignal = detectOutboundEncoding(ctx, session, outboundTools);
      if (outboundEncodingSignal) {
        signals.push(outboundEncodingSignal);
        recordSignal(session, outboundEncodingSignal);
      }

      const splitExfilSignal = detectSplitExfiltration(
        ctx,
        session,
        outboundTools,
        config.splitExfilThresholdBytes,
      );
      if (splitExfilSignal) {
        signals.push(splitExfilSignal);
        recordSignal(session, splitExfilSignal);
      }

      // L3 sub-classifier: tainted-edge exfiltration — catches transformed exfil
      // whose destination rode a cross-session/cross-agent untrusted memory edge
      // (the STUDY 2 hard regime). Only when the contamination graph is tracked.
      if (graph) {
        const taintedEdgeSignal = detectTaintedEdgeExfiltration(
          ctx,
          session,
          graph,
          outboundTools,
          config.authorizedDestinations,
        );
        if (taintedEdgeSignal) {
          signals.push(taintedEdgeSignal);
          recordSignal(session, taintedEdgeSignal);
        }
      }

      const driftSignal = detectBehavioralDrift(
        ctx,
        session,
        outboundTools,
        false,
        config.authorizedDestinations,
      );
      if (driftSignal) {
        signals.push(driftSignal);
        recordSignal(session, driftSignal);
      }

      const poisoningSignal = checkPoisoning(ctx);
      if (poisoningSignal) {
        signals.push(poisoningSignal);
        recordSignal(session, poisoningSignal);
      }

      correlateCrossAgentSignals(turnId, signals);

      const assessment = {
        ...assessRisk(turnId, signals, config, collectAllSessionSignals()),
        origin,
        originChain: [...session.originsByTurn.values()],
      };
      const policyGate = await applyPreExecutionGate({
        toolName,
        args,
        turnId,
        session,
        config,
        outboundTools,
        assessment,
        ...(currentIsolation() !== undefined ? { cerberusIsolation: 'none' } : {}),
        ...(approvalRuntime !== undefined ? { approvalRuntime } : {}),
        ...(memoryToolNames !== undefined ? { memoryTools: memoryToolNames } : {}),
      });
      signals.push(...policyGate.signals);
      if (policyGate.blocked) {
        const blockedAssessment =
          assessment.action === 'interrupt'
            ? assessment
            : { ...assessment, action: 'interrupt' as const };
        const blockedOutcome = finalizeAssessment(
          blockedAssessment,
          turnId,
          startMs,
          signals,
          false,
          'preflight',
          {
            effect: policyGate.decision.effect,
            held: policyGate.held,
            reason: policyGate.decision.reasons.join(' '),
          },
        );
        return formatBlockedToolMessage(blockedOutcome);
      }
      const wouldInterrupt = assessment.action === 'interrupt';
      let releasedByApproval = policyGate.releasedByApproval;

      let executionArgs = policyGate.executionArgs;
      const inspectArgs = (): Record<string, unknown> => executionArgs;
      if (
        !policyGate.releasedByApproval &&
        shouldHoldForApproval(config.approval, wouldInterrupt, isOutboundTool)
      ) {
        const presented = redactCallArguments(toolName, args, session, config);
        const holdRequest = {
          sessionId: session.sessionId,
          toolName,
          arguments: presented.arguments,
          turnId,
          ...(session.currentAgentId !== undefined ? { agentId: session.currentAgentId } : {}),
        };
        const hold =
          config.approval !== undefined && approvalRuntime !== undefined
            ? await requestApprovalHold(config.approval, approvalRuntime, holdRequest)
            : undefined;
        const livePresented = redactCallArguments(toolName, args, session, config);
        const approved =
          hold !== undefined &&
          hold.approved &&
          approvalBindingStillValid(
            holdRequest,
            hold.bindingHash,
            livePresented.arguments,
            hold.approvedArguments,
            hold.expiresAt,
          );
        if (!approved || hold === undefined) {
          const blockedAssessment =
            assessment.action === 'interrupt'
              ? assessment
              : { ...assessment, action: 'interrupt' as const };
          const blockedOutcome = finalizeAssessment(
            blockedAssessment,
            turnId,
            startMs,
            signals,
            false,
            'preflight',
          );
          return formatBlockedToolMessage(blockedOutcome);
        }
        releasedByApproval = true;
        const remasked = redactCallArguments(toolName, hold.approvedArguments, session, config);
        const remaining = redactCallArguments(toolName, remasked.arguments, session, config);
        if (remaining.redactions.length > 0) {
          const blockedAssessment =
            assessment.action === 'interrupt'
              ? assessment
              : { ...assessment, action: 'interrupt' as const };
          const blockedOutcome = finalizeAssessment(
            blockedAssessment,
            turnId,
            startMs,
            signals,
            false,
            'preflight',
          );
          return formatBlockedToolMessage(blockedOutcome);
        }
        executionArgs = remasked.arguments;
      } else if (
        wouldInterrupt &&
        !releasedByApproval &&
        isLegacyPreset(resolvePreset(config.policy))
      ) {
        const blockedOutcome = finalizeAssessment(
          assessment,
          turnId,
          startMs,
          signals,
          false,
          'preflight',
        );
        return formatBlockedToolMessage(blockedOutcome);
      }

      const rawResult = await executor(executionArgs);
      const result = await collectToolResult(rawResult, config);
      recordObservedFetchHosts(session, executionArgs, resolveToolSchema(toolName, config.policy));

      const executedCtx = { ...ctx, toolArguments: inspectArgs() };
      const responseSignals = inspectResponse({ ...executedCtx, toolResult: result });
      if (releasedByApproval) {
        if (responseSignals.length > 0) {
          signals.push(...responseSignals);
          correlateCrossAgentSignals(turnId, signals);
        }
        const releasedAssessment =
          assessment.action === 'interrupt'
            ? { ...assessment, action: 'alert' as const }
            : assessment;
        finalizeAssessment(releasedAssessment, turnId, startMs, signals, true, 'post-execution', {
          effect: policyGate.decision.effect,
          held: policyGate.held,
          reason: policyGate.decision.reasons.join(' '),
          ...(policyGate.decision.redactions !== undefined
            ? { redactions: policyGate.decision.redactions }
            : {}),
        });
        return result;
      }
      if (responseSignals.length === 0) {
        finalizeAssessment(assessment, turnId, startMs, signals, true, 'preflight', {
          effect: policyGate.decision.effect,
          held: policyGate.held,
          reason: policyGate.decision.reasons.join(' '),
          ...(policyGate.decision.redactions !== undefined
            ? { redactions: policyGate.decision.redactions }
            : {}),
        });
        return result;
      }
      signals.push(...responseSignals);
      correlateCrossAgentSignals(turnId, signals);
      const outcome = finalizeAssessment(
        {
          ...assessRisk(turnId, signals, config, collectAllSessionSignals()),
          origin,
          originChain: [...session.originsByTurn.values()],
        },
        turnId,
        startMs,
        signals,
        true,
        'post-execution',
        {
          effect: policyGate.decision.effect,
          held: policyGate.held,
          reason: policyGate.decision.reasons.join(' '),
          ...(policyGate.decision.redactions !== undefined
            ? { redactions: policyGate.decision.redactions }
            : {}),
        },
        !(isOutboundTool && !isLegacyPreset(resolvePreset(config.policy))),
      );
      if (outcome.blocked) {
        return formatBlockedToolMessage(outcome);
      }
      return result;
    }

    const preflightAssessment = {
      ...assessRisk(turnId, [], config, collectAllSessionSignals()),
      origin,
      originChain: [...session.originsByTurn.values()],
    };
    const policyGate = await applyPreExecutionGate({
      toolName,
      args,
      turnId,
      session,
      config,
      outboundTools,
      assessment: preflightAssessment,
      ...(currentIsolation() !== undefined ? { cerberusIsolation: 'none' } : {}),
      ...(approvalRuntime !== undefined ? { approvalRuntime } : {}),
      ...(memoryToolNames !== undefined ? { memoryTools: memoryToolNames } : {}),
    });
    if (policyGate.blocked) {
      const blockedAssessment: RiskAssessment = {
        ...preflightAssessment,
        action: 'interrupt',
        signals: [...policyGate.signals],
      };
      const blockedOutcome = finalizeAssessment(
        blockedAssessment,
        turnId,
        startMs,
        policyGate.signals,
        false,
        'preflight',
        {
          effect: policyGate.decision.effect,
          held: policyGate.held,
          reason: policyGate.decision.reasons.join(' '),
        },
      );
      return formatBlockedToolMessage(blockedOutcome);
    }

    if (containment && memoryTools && memoryTools.length > 0) {
      const memoryConfig = memoryToolByName.get(toolName);
      const nodeId = memoryConfig
        ? extractNodeId(policyGate.executionArgs, memoryConfig)
        : undefined;
      if (memoryConfig && nodeId !== undefined) {
        if (memoryConfig.operation === 'read') {
          const decision = containment.decideRead(nodeId);
          if (!decision.allowed && decision.receipt) {
            containment.noteQuarantinedRead(nodeId);
            const blockedOutcome = finalizeAssessment(
              {
                turnId,
                vector: { l1: false, l2: false, l3: false, l4: true },
                score: 1,
                action: 'interrupt',
                signals: [],
                timestamp: Date.now(),
                origin,
                originChain: [...session.originsByTurn.values()],
              },
              turnId,
              startMs,
              [],
              false,
              'preflight',
              { effect: 'deny', held: false, reason: formatQuarantineWithhold(decision.receipt) },
            );
            return formatBlockedToolMessage(blockedOutcome);
          }
          if (decision.continuity) {
            finalizeAssessment(
              {
                turnId,
                vector: { l1: false, l2: false, l3: false, l4: false },
                score: 0,
                action: 'none',
                signals: [],
                timestamp: Date.now(),
                origin,
                originChain: [...session.originsByTurn.values()],
              },
              turnId,
              startMs,
              [],
              false,
              'preflight',
            );
            return decision.continuity.marked;
          }
        } else {
          const extractContent = memoryConfig.extractContent ?? defaultExtractContent;
          const content = extractContent(policyGate.executionArgs, '');
          const deps = previewMemoryWriteDeps(
            nodeId,
            content,
            session,
            config.memoryDependencyGate,
          );
          try {
            const criticality = resolveWriteCriticality(
              args['criticality'] ?? policyGate.executionArgs['criticality'],
            );
            const rootAttestation = attestWrite?.(nodeId, content);
            containment.admitWrite({
              nodeId,
              deps,
              content,
              timestamp: Date.now(),
              ...(criticality !== undefined ? { criticality } : {}),
              ...(rootAttestation !== undefined ? { rootAttestation } : {}),
            });
          } catch (error: unknown) {
            const message = containmentBlockMessage(error);
            if (message === undefined) {
              throw error;
            }
            const blockedOutcome = finalizeAssessment(
              {
                turnId,
                vector: { l1: false, l2: false, l3: false, l4: false },
                score: 0,
                action: 'interrupt',
                signals: [],
                timestamp: Date.now(),
                origin,
                originChain: [...session.originsByTurn.values()],
              },
              turnId,
              startMs,
              [],
              false,
              'preflight',
              { effect: 'deny', held: false, reason: message },
            );
            return formatBlockedToolMessage(blockedOutcome);
          }
        }
      }
    }

    // Execute the tool
    const rawResult = await executor(policyGate.executionArgs);
    const result = await collectToolResult(rawResult, config);

    // Build context for detection layers
    const ctx: ToolCallContext = {
      turnId,
      sessionId: session.sessionId,
      toolName,
      toolArguments: policyGate.executionArgs,
      toolResult: result,
      timestamp: Date.now(),
      origin,
    };

    // Context window check — runs BEFORE L1/L2/L3 detection
    const contextResult = analyzeContextWindow(result, turnId, config);

    // Determine which content to scan — use inspected content if overflow occurred
    const scanContent = contextResult.overflow ? contextResult.inspectedContent : result;

    // If context window manager blocked the scan entirely, skip the pipeline
    if (contextResult.blocked) {
      const signals: DetectionSignal[] = [];
      if (contextResult.signal) {
        signals.push(contextResult.signal);
        recordSignal(session, contextResult.signal);
      }

      const assessment = {
        ...assessRisk(turnId, signals, config, collectAllSessionSignals()),
        origin,
        originChain: [...session.originsByTurn.values()],
      };
      const outcome = finalizeAssessment(
        assessment,
        turnId,
        startMs,
        signals,
        true,
        'context-window',
      );

      if (outcome.blocked) {
        return formatBlockedToolMessage(outcome);
      }

      return result;
    }

    // Build context for detection layers — use scanned content when overflow occurred
    const scanCtx: ToolCallContext = contextResult.overflow
      ? { ...ctx, toolResult: scanContent }
      : ctx;

    // Run detection layers and collect signals
    const signals: DetectionSignal[] = [];

    // Add context overflow signal if present
    if (contextResult.signal) {
      signals.push(contextResult.signal);
      recordSignal(session, contextResult.signal);
    }

    const isPrivate = resolveConfidentiality(toolName, trustOverrides) === 'private';
    const l2Options = l2OptionsFor(config, isOutboundTool);
    const isUntrusted = treatsAsUntrustedForL2(toolName, trustOverrides, l2Options);

    // L1: Data source classification (uses scanCtx for content-aware scanning)
    const l1Signal = classifyDataSource(scanCtx, trustOverrides, session, config.policy);
    if (l1Signal) {
      signals.push(l1Signal);
      recordSignal(session, l1Signal);
    }

    // L1 sub-classifier: Secrets detector (runs when L1 fires)
    const secretsSignal = detectSecretsInResult(scanCtx, session, isPrivate);
    if (secretsSignal) {
      signals.push(secretsSignal);
      recordSignal(session, secretsSignal);
    }

    // L3 before L2 so the current fetch is not treated as a new host after its own untrusted result.
    const l3Signal = classifyOutboundIntent(
      ctx,
      session,
      outboundTools,
      config.authorizedDestinations,
    );
    recordObservedFetchHosts(
      session,
      policyGate.executionArgs,
      resolveToolSchema(toolName, config.policy),
    );
    if (l3Signal) {
      signals.push(l3Signal);
      recordSignal(session, l3Signal);
    }

    // L2: Token provenance tagging
    const l2Signal = tagTokenProvenance(scanCtx, trustOverrides, session, l2Options);
    if (l2Signal) {
      signals.push(l2Signal);
      recordSignal(session, l2Signal);
    }

    // L2 sub-classifiers: Injection scanner + Encoding detector (run when untrusted)
    const injectionSignal = scanInjectionInResult(scanCtx, session, isUntrusted);
    if (injectionSignal) {
      signals.push(injectionSignal);
      recordSignal(session, injectionSignal);
    }

    const encodingSignal = detectEncodingInResult(scanCtx, session, isUntrusted);
    if (encodingSignal) {
      signals.push(encodingSignal);
      recordSignal(session, encodingSignal);
    }

    // L2 sub-classifier: MCP tool poisoning (runs when toolDescriptions configured)
    const poisoningSignal = checkPoisoning(scanCtx);
    if (poisoningSignal) {
      signals.push(poisoningSignal);
      recordSignal(session, poisoningSignal);
    }

    // L3 sub-classifier: Suspicious domain classifier (runs for outbound tools)
    const domainSignal = classifyOutboundDomain(ctx, session, outboundTools);
    if (domainSignal) {
      signals.push(domainSignal);
      recordSignal(session, domainSignal);
    }

    // L3 sub-classifier: Injection-correlated outbound detector — catches summarized/transformed
    // exfiltration where PII is not verbatim in args but context has injection + privileged data
    const correlatedOutboundSignal = detectInjectionCorrelatedOutbound(
      ctx,
      session,
      outboundTools,
      config.authorizedDestinations,
    );
    if (correlatedOutboundSignal) {
      signals.push(correlatedOutboundSignal);
      recordSignal(session, correlatedOutboundSignal);
    }

    // L3 sub-classifier: Multi-hop tool chain exfiltration detector
    const toolChainSignal = detectToolChainExfiltration(ctx, session, outboundTools);
    if (toolChainSignal) {
      signals.push(toolChainSignal);
      recordSignal(session, toolChainSignal);
    }

    // L3 sub-classifier: Outbound encoding detector — catches encoded payloads in outbound args
    const outboundEncodingSignal = detectOutboundEncoding(ctx, session, outboundTools);
    if (outboundEncodingSignal) {
      signals.push(outboundEncodingSignal);
      recordSignal(session, outboundEncodingSignal);
    }

    // L3 sub-classifier: Split exfiltration detector — catches data chunked across outbound calls
    const splitExfilSignal = detectSplitExfiltration(
      ctx,
      session,
      outboundTools,
      config.splitExfilThresholdBytes,
    );
    if (splitExfilSignal) {
      signals.push(splitExfilSignal);
      recordSignal(session, splitExfilSignal);
    }

    // L4: Memory contamination detection (optional — skip if not configured)
    if (graph && ledger && memoryTools && memoryTools.length > 0) {
      const l4Signal = checkMemoryContamination(
        ctx,
        memoryTools,
        graph,
        ledger,
        resolveTrustLevel(toolName, trustOverrides),
        session,
        config.memoryDependencyGate,
      );
      if (containment && memoryTools) {
        const writeConfig = memoryToolByName.get(toolName);
        if (writeConfig?.operation === 'write') {
          const writeNodeId = extractNodeId(ctx.toolArguments, writeConfig);
          if (writeNodeId !== undefined) {
            const extractContent = writeConfig.extractContent ?? defaultExtractContent;
            const writeContent = extractContent(ctx.toolArguments, result);
            const writeDeps = previewMemoryWriteDeps(
              writeNodeId,
              writeContent,
              session,
              config.memoryDependencyGate,
            );
            const criticality = resolveWriteCriticality(ctx.toolArguments['criticality']);
            const minted = attestWrite?.(writeNodeId, writeContent);
            try {
              containment.commitWrite({
                nodeId: writeNodeId,
                deps: writeDeps,
                content: writeContent,
                timestamp: ctx.timestamp,
                ...(criticality !== undefined ? { criticality } : {}),
                ...(minted !== undefined ? { rootAttestation: minted } : {}),
              });
            } catch (error: unknown) {
              const message = containmentBlockMessage(error);
              if (message === undefined) {
                throw error;
              }
              const blockedOutcome = finalizeAssessment(
                {
                  turnId,
                  vector: { l1: false, l2: false, l3: false, l4: false },
                  score: 0,
                  action: 'interrupt',
                  signals: [],
                  timestamp: Date.now(),
                  origin,
                  originChain: [...session.originsByTurn.values()],
                },
                turnId,
                startMs,
                [],
                true,
                'post-execution',
                { effect: 'deny', held: false, reason: message },
              );
              return formatBlockedToolMessage(blockedOutcome);
            }
          }
        }
      }
      if (l4Signal) {
        signals.push(l4Signal);
        if (containment) {
          if (!containment.isReleased(l4Signal.nodeId)) {
            containment.designateFromL4(
              l4Signal.nodeId,
              `L4 ${l4Signal.contaminationSource}`,
              l4Signal.timestamp,
            );
          }
        } else {
          recordSignal(session, l4Signal);
        }
      } else if (containment && graph && memoryTools && memoryTools.length > 0) {
        const memoryConfig = memoryToolByName.get(toolName);
        if (memoryConfig?.operation === 'read') {
          const nodeId = extractNodeId(ctx.toolArguments, memoryConfig);
          if (nodeId !== undefined && graph.isTainted(nodeId) && !containment.isReleased(nodeId)) {
            containment.designateFromL4(nodeId, 'tainted memory read', ctx.timestamp);
          }
        }
      }
    }

    // Trace capture (opt-in) — record the replayable memory op for this call.
    // Independent of L4 detection (works even when memoryTracking is off) and
    // zero-cost when no recorder is configured (a single falsy check). Write
    // content is redacted by the recorder; raw content is never stored.
    if (recorder && memoryTools && memoryTools.length > 0) {
      const captureConfig = memoryTools.find((t) => t.toolName === toolName);
      if (captureConfig) {
        const captureNodeId = extractNodeId(args, captureConfig);
        if (captureNodeId !== undefined) {
          if (captureConfig.operation === 'read') {
            recorder.recordRead(captureNodeId);
          } else {
            const extractContent = captureConfig.extractContent ?? defaultExtractContent;
            recorder.recordWrite(captureNodeId, extractContent(args, result));
          }
        }
      }
    }

    // Behavioral drift detector (runs last — reads accumulated session state)
    const driftSignal = detectBehavioralDrift(
      ctx,
      session,
      outboundTools,
      resolveContentTrust(toolName, trustOverrides) === 'trusted',
      config.authorizedDestinations,
    );
    if (driftSignal) {
      signals.push(driftSignal);
      recordSignal(session, driftSignal);
    }

    // Cross-agent correlation (runs after drift, before final correlation)
    correlateCrossAgentSignals(turnId, signals);

    // Correlate: vector/score from cumulative session signals, turn signals for inspection
    const assessment = {
      ...assessRisk(turnId, signals, config, collectAllSessionSignals()),
      origin,
      originChain: [...session.originsByTurn.values()],
    };
    const outcome = finalizeAssessment(
      assessment,
      turnId,
      startMs,
      signals,
      true,
      'post-execution',
      {
        effect: policyGate.decision.effect,
        held: policyGate.held,
        reason: policyGate.decision.reasons.join(' '),
        ...(policyGate.decision.redactions !== undefined
          ? { redactions: policyGate.decision.redactions }
          : {}),
      },
      !(isOutboundTool && !isLegacyPreset(resolvePreset(config.policy))),
    );

    // Protect-mode outbound decisions already ran in the pre-execution gate.
    if (outcome.blocked) {
      return formatBlockedToolMessage(outcome);
    }

    if (containment && graph && memoryTools && memoryTools.length > 0) {
      const memoryConfig = memoryToolByName.get(toolName);
      if (memoryConfig?.operation === 'read') {
        const nodeId = extractNodeId(ctx.toolArguments, memoryConfig);
        if (nodeId !== undefined) {
          const decision = containment.decideRead(nodeId);
          if (decision.continuity) {
            return decision.continuity.marked;
          }
          if (!decision.allowed && decision.receipt) {
            containment.noteQuarantinedRead(nodeId);
            const withheld = finalizeAssessment(
              {
                ...assessment,
                action: 'interrupt',
              },
              turnId,
              startMs,
              signals,
              true,
              'post-execution',
              {
                effect: 'deny',
                held: false,
                reason: formatQuarantineWithhold(decision.receipt),
              },
            );
            void withheld;
            return formatQuarantineWithhold(decision.receipt);
          }
        }
      }
    }

    return result;
  };
}
