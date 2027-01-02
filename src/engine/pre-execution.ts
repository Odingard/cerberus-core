/**
 * Pre-execution policy gate. Runs for every guarded tool call before
 * the executor. Fail closed on deny, hold timeout, or missing approval.
 */

import type { CerberusConfig } from '../types/config.js';
import type { DetectionSignal, RiskAssessment } from '../types/signals.js';
import type { DetectionSession } from './session.js';
import { recordSignal } from './session.js';
import { evaluatePolicyAsync } from '../policy/pdp.js';
import { policyDetectionSignal } from '../policy/signals.js';
import type { IsolationLevel, PolicyDecision, RedactionRecord } from '../policy/types.js';
import type { ApprovalRuntime } from './approval.js';
import { approvalBindingStillValid, requestApprovalHold } from './approval.js';
import { isLegacyPreset, resolvePreset } from '../policy/defaults.js';
import { consumeCallLimits } from '../policy/limits.js';
import { redactCallArguments } from '../policy/redact.js';

export interface PreExecutionGateInput {
  readonly toolName: string;
  readonly args: Record<string, unknown>;
  readonly turnId: string;
  readonly session: DetectionSession;
  readonly config: CerberusConfig;
  readonly outboundTools: readonly string[];
  readonly assessment?: RiskAssessment;
  readonly approvalRuntime?: ApprovalRuntime;
  readonly cerberusIsolation?: IsolationLevel;
  readonly memoryTools?: readonly string[];
}

export interface PreExecutionGateResult {
  readonly blocked: boolean;
  readonly held: boolean;
  readonly releasedByApproval: boolean;
  readonly executionArgs: Record<string, unknown>;
  readonly decision: PolicyDecision;
  readonly signals: readonly DetectionSignal[];
}

function recordPolicySignals(
  session: DetectionSession,
  turnId: string,
  toolName: string,
  decision: PolicyDecision,
): DetectionSignal[] {
  const recorded: DetectionSignal[] = [];
  for (const name of decision.signals) {
    const signal = policyDetectionSignal(name, turnId, toolName, decision.reasons.join(' '));
    recorded.push(signal);
    recordSignal(session, signal);
  }
  return recorded;
}

/**
 * Decide whether the call may run. Holds wait for an authenticated
 * approval callback bound to the exact arguments. No callback means deny.
 */
export async function applyPreExecutionGate(
  input: PreExecutionGateInput,
): Promise<PreExecutionGateResult> {
  const decision = await evaluatePolicyAsync({
    toolName: input.toolName,
    args: input.args,
    outboundTools: input.outboundTools,
    session: input.session,
    config: input.config,
    ...(input.assessment !== undefined ? { assessment: input.assessment } : {}),
    ...(input.cerberusIsolation !== undefined
      ? { cerberusIsolation: input.cerberusIsolation }
      : {}),
    ...(input.memoryTools !== undefined ? { memoryTools: input.memoryTools } : {}),
  });
  const signals = recordPolicySignals(input.session, input.turnId, input.toolName, decision);

  const enforceLimits = async (
    args: Record<string, unknown>,
    current: PolicyDecision,
  ): Promise<PreExecutionGateResult | undefined> => {
    const limited = await consumeCallLimits({
      toolName: input.toolName,
      args,
      capability: current.capability,
      config: input.config,
      session: input.session,
    });
    if (limited.allowed) {
      return undefined;
    }
    const denied: PolicyDecision = {
      ...current,
      effect: 'deny',
      reasons: [...current.reasons, limited.reason ?? 'Runtime limit exceeded.'],
      signals: [...current.signals, 'LIMIT_EXCEEDED', 'POLICY_DENIED'],
      highImpact: true,
    };
    signals.push(...recordPolicySignals(input.session, input.turnId, input.toolName, denied));
    return {
      blocked: true,
      held: false,
      releasedByApproval: false,
      executionArgs: args,
      decision: denied,
      signals,
    };
  };

  if (isLegacyPreset(resolvePreset(input.config.policy))) {
    if (decision.effect === 'deny' || decision.effect === 'hold') {
      return {
        blocked: true,
        held: decision.effect === 'hold',
        releasedByApproval: false,
        executionArgs: input.args,
        decision,
        signals,
      };
    }
    const legacyArgs =
      decision.effect === 'redact' && decision.redactedArguments !== undefined
        ? { ...decision.redactedArguments }
        : input.args;
    const blockedByLimit = await enforceLimits(legacyArgs, decision);
    if (blockedByLimit !== undefined) {
      return blockedByLimit;
    }
    return {
      blocked: false,
      held: false,
      releasedByApproval: false,
      executionArgs: legacyArgs,
      decision,
      signals,
    };
  }

  if (decision.effect === 'deny') {
    return {
      blocked: true,
      held: false,
      releasedByApproval: false,
      executionArgs: input.args,
      decision,
      signals,
    };
  }

  if (decision.effect === 'redact') {
    const executionArgs =
      decision.redactedArguments !== undefined ? { ...decision.redactedArguments } : input.args;
    const blockedByLimit = await enforceLimits(executionArgs, decision);
    if (blockedByLimit !== undefined) {
      return blockedByLimit;
    }
    return {
      blocked: false,
      held: false,
      releasedByApproval: false,
      executionArgs,
      decision,
      signals,
    };
  }

  if (decision.effect === 'hold') {
    const approval = input.config.approval;
    if (approval === undefined || approval.mode === 'off' || input.approvalRuntime === undefined) {
      return {
        blocked: true,
        held: true,
        releasedByApproval: false,
        executionArgs: input.args,
        decision,
        signals,
      };
    }
    const presented = redactCallArguments(input.toolName, input.args, input.session, input.config);
    const holdRequest = {
      sessionId: input.session.sessionId,
      toolName: input.toolName,
      arguments: presented.arguments,
      turnId: input.turnId,
      facts: decision.facts,
      expiresAt: Date.now() + approval.timeoutMs,
      ...(input.session.currentAgentId !== undefined
        ? { agentId: input.session.currentAgentId }
        : {}),
    };
    const hold = await requestApprovalHold(approval, input.approvalRuntime, holdRequest);
    const livePresented = redactCallArguments(
      input.toolName,
      input.args,
      input.session,
      input.config,
    );
    const approved =
      hold.approved &&
      approvalBindingStillValid(
        { ...holdRequest, expiresAt: hold.expiresAt },
        hold.bindingHash,
        livePresented.arguments,
        hold.approvedArguments,
        hold.expiresAt,
      );
    if (!approved) {
      return {
        blocked: true,
        held: true,
        releasedByApproval: false,
        executionArgs: input.args,
        decision,
        signals,
      };
    }
    const remasked = redactCallArguments(
      input.toolName,
      hold.approvedArguments,
      input.session,
      input.config,
    );
    const recheck = await evaluatePolicyAsync({
      toolName: input.toolName,
      args: remasked.arguments,
      outboundTools: input.outboundTools,
      session: input.session,
      config: input.config,
      ...(input.assessment !== undefined ? { assessment: input.assessment } : {}),
      ...(input.memoryTools !== undefined ? { memoryTools: input.memoryTools } : {}),
    });
    if (recheck.effect === 'deny') {
      return {
        blocked: true,
        held: true,
        releasedByApproval: false,
        executionArgs: input.args,
        decision: recheck,
        signals,
      };
    }
    const remaining = redactCallArguments(
      input.toolName,
      remasked.arguments,
      input.session,
      input.config,
    );
    if (remaining.redactions.length > 0) {
      const denied: PolicyDecision = {
        ...recheck,
        effect: 'deny',
        reasons: [...recheck.reasons, 'Masked arguments still contain sensitive values.'],
        signals: [...recheck.signals, 'POLICY_DENIED'],
        highImpact: true,
      };
      return {
        blocked: true,
        held: true,
        releasedByApproval: false,
        executionArgs: input.args,
        decision: denied,
        signals,
      };
    }
    const approvedArgs =
      recheck.effect === 'redact' && recheck.redactedArguments !== undefined
        ? { ...recheck.redactedArguments }
        : remasked.arguments;
    const redactions: readonly RedactionRecord[] =
      remasked.redactions.length > 0
        ? remasked.redactions
        : presented.redactions.length > 0
          ? presented.redactions
          : (recheck.redactions ?? []);
    const releasedDecision: PolicyDecision =
      redactions.length > 0
        ? {
            ...recheck,
            effect: 'redact',
            reasons: [...recheck.reasons, 'Outbound arguments were masked before execution.'],
            signals: recheck.signals.includes('POLICY_REDACTED')
              ? recheck.signals
              : [...recheck.signals, 'POLICY_REDACTED'],
            redactedArguments: approvedArgs,
            redactions,
          }
        : recheck.effect === 'redact'
          ? recheck
          : decision;
    const blockedByLimit = await enforceLimits(approvedArgs, releasedDecision);
    if (blockedByLimit !== undefined) {
      return blockedByLimit;
    }
    return {
      blocked: false,
      held: true,
      releasedByApproval: true,
      executionArgs: approvedArgs,
      decision: releasedDecision,
      signals,
    };
  }

  const blockedByLimit = await enforceLimits(input.args, decision);
  if (blockedByLimit !== undefined) {
    return blockedByLimit;
  }

  return {
    blocked: false,
    held: false,
    releasedByApproval: false,
    executionArgs: input.args,
    decision,
    signals,
  };
}
