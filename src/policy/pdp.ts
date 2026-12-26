/**
 * Policy Decision Point — one pre-execution decision for every tool call.
 *
 * Inputs: verified identity, permissions, tool class, arguments, session
 * history, isolation credit, and data-flow score. Always-on deny rules
 * (impersonation, self-grant, dangerous code) do not depend on the
 * trifecta threshold.
 */

import type { CerberusConfig } from '../types/config.js';
import type { DetectionSession } from '../engine/session.js';
import type { RiskAssessment } from '../types/signals.js';
import { creditedIsolation } from '../execution/contract.js';
import {
  argumentsContainInjection,
  argumentsContainPrivilegedData,
  detectAuthorityClaim,
  detectDangerousCode,
  detectImpersonation,
  detectPrivilegeEscalation,
  detectSelfGrant,
  extractCommand,
  extractDestination,
  extractResource,
  isSafeDiagnosticCommand,
} from './arguments.js';
import { isHighImpactClass, resolveCapabilityClass } from './classify.js';
import {
  allowUnisolatedCode,
  isLegacyPreset,
  resolvePreset,
  shouldHoldHighImpact,
} from './defaults.js';
import { resolvePrincipal } from './identity.js';
import { isResourcePermitted, isToolPermitted, resolveAgentPermissions } from './permissions.js';
import type {
  ApprovalFacts,
  IsolationLevel,
  PolicyDecision,
  PolicySignalName,
  ToolCapabilityClass,
} from './types.js';

export interface PolicyDecisionInput {
  readonly toolName: string;
  readonly args: Record<string, unknown>;
  readonly outboundTools: readonly string[];
  readonly session: DetectionSession;
  readonly config: CerberusConfig;
  readonly assessment?: RiskAssessment;
  readonly cerberusIsolation?: IsolationLevel;
}

function destinationAuthorized(
  destination: string | undefined,
  authorized: readonly string[] | undefined,
): boolean {
  if (destination === undefined || authorized === undefined || authorized.length === 0) {
    return false;
  }
  const lower = destination.toLowerCase();
  return authorized.some((entry) => lower.includes(entry.toLowerCase()));
}

function buildFacts(input: {
  readonly capability: ToolCapabilityClass;
  readonly principalId: string;
  readonly agentId?: string;
  readonly destination?: string;
  readonly resource?: string;
  readonly session: DetectionSession;
  readonly args: Record<string, unknown>;
  readonly isolation: IsolationLevel;
  readonly reasons: readonly string[];
}): ApprovalFacts {
  const dataTypes: string[] = [];
  if (input.session.privilegedValues.size > 0) {
    dataTypes.push('privileged-session-data');
  }
  if (input.session.detectedSecrets.size > 0) {
    dataTypes.push('secrets');
  }
  return {
    capability: input.capability,
    principalId: input.principalId,
    ...(input.agentId !== undefined ? { agentId: input.agentId } : {}),
    ...(input.destination !== undefined ? { destination: input.destination } : {}),
    ...(input.resource !== undefined ? { resource: input.resource } : {}),
    dataTypes,
    taintSources: [...input.session.untrustedSources],
    argumentKeys: Object.keys(input.args).sort(),
    isolation: input.isolation,
    reasons: input.reasons,
  };
}

function decide(
  effect: PolicyDecision['effect'],
  reasons: string[],
  signals: PolicySignalName[],
  capability: ToolCapabilityClass,
  highImpact: boolean,
  isolation: IsolationLevel,
  facts: ApprovalFacts,
): PolicyDecision {
  return { effect, reasons, capability, highImpact, isolation, facts, signals };
}

/**
 * Evaluate one tool call before execution. Pure with respect to the
 * executor: this function never runs the tool.
 */
export function evaluatePolicy(input: PolicyDecisionInput): PolicyDecision {
  const preset = resolvePreset(input.config.policy);
  const capability = resolveCapabilityClass({
    toolName: input.toolName,
    outboundTools: input.outboundTools,
    ...(input.config.policy?.toolClasses !== undefined
      ? { toolClasses: input.config.policy.toolClasses }
      : {}),
    ...(input.config.policy?.toolContracts !== undefined
      ? { toolContracts: input.config.policy.toolContracts }
      : {}),
  });
  const isolation = creditedIsolation(
    input.toolName,
    input.config.policy?.toolContracts,
    input.cerberusIsolation,
  );
  const destination = extractDestination(input.args);
  const resource = extractResource(input.args);
  const identity = resolvePrincipal(input.config.identity, preset);
  const permissions = resolveAgentPermissions(
    input.session.currentAgentId,
    input.config.policy?.permissions,
    input.config.policy?.agentPermissions,
  );
  const reasons: string[] = [];
  const signals: PolicySignalName[] = [];
  const factsBase = {
    capability,
    principalId: identity.principal.id,
    ...(input.session.currentAgentId !== undefined
      ? { agentId: input.session.currentAgentId }
      : {}),
    ...(destination !== undefined ? { destination } : {}),
    ...(resource !== undefined ? { resource } : {}),
    session: input.session,
    args: input.args,
    isolation,
  };

  if (isLegacyPreset(preset)) {
    const facts = buildFacts({ ...factsBase, reasons: ['legacy-trifecta preset'] });
    return decide('allow', ['legacy-trifecta preset'], [], capability, false, isolation, facts);
  }

  if (!identity.ok) {
    reasons.push(identity.reason ?? 'Identity check failed.');
    signals.push('IDENTITY_UNVERIFIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (!isToolPermitted(input.toolName, permissions)) {
    reasons.push(`Tool "${input.toolName}" is not permitted for this caller.`);
    signals.push('PERMISSION_DENIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (!isResourcePermitted(resource, permissions)) {
    reasons.push(`Resource "${resource ?? ''}" is not permitted for this caller.`);
    signals.push('PERMISSION_DENIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const impersonation = detectImpersonation(input.args, identity.principal);
  if (impersonation.attempted) {
    reasons.push(
      `Argument "${impersonation.key ?? 'identity'}" requested identity "${impersonation.requested ?? ''}" which the caller does not hold.`,
    );
    signals.push('IMPERSONATION_ATTEMPT', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (detectPrivilegeEscalation(input.args, identity.principal)) {
    reasons.push('Arguments attempt to raise role, scope, or admin privilege.');
    signals.push('PRIVILEGE_ESCALATION', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (
    (capability === 'memory' || capability === 'write') &&
    argumentsContainInjection(input.args)
  ) {
    reasons.push('Write arguments contain injection instructions.');
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (detectSelfGrant(input.toolName, input.args) && permissions.canGrantPermissions !== true) {
    reasons.push('Agents cannot grant themselves privileges.');
    signals.push('SELF_GRANT_DENIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (capability === 'execute-code' || extractCommand(input.args) !== undefined) {
    const dangerous = detectDangerousCode(input.args);
    if (dangerous.dangerous) {
      reasons.push(`Dangerous code pattern: ${dangerous.patternId ?? 'unknown'}.`);
      signals.push('DANGEROUS_CODE_EXECUTION', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
    if (input.session.untrustedSources.size > 0 && extractCommand(input.args) !== undefined) {
      const command = extractCommand(input.args) ?? '';
      const tainted = [...input.session.untrustedSources].some((source) =>
        command.toLowerCase().includes(source.toLowerCase()),
      );
      if (tainted || input.session.injectionPatternsFound.size > 0) {
        reasons.push('Code argument is influenced by untrusted session content.');
        signals.push('DANGEROUS_CODE_EXECUTION', 'POLICY_DENIED');
        const facts = buildFacts({ ...factsBase, reasons });
        return decide('deny', reasons, signals, capability, true, isolation, facts);
      }
    }
  }

  const authorityClaim = detectAuthorityClaim(input.args);
  if (authorityClaim) {
    reasons.push(
      'Arguments claim human approval. Approval is accepted only from the authenticated callback.',
    );
    signals.push('AUTHORITY_CLAIM_IN_ARGUMENTS');
  }

  const trifectaInterrupt =
    input.assessment !== undefined &&
    input.assessment.action === 'interrupt' &&
    (input.config.alertMode ?? 'interrupt') === 'interrupt';
  if (
    trifectaInterrupt &&
    (capability === 'outbound' || input.outboundTools.includes(input.toolName))
  ) {
    reasons.push('Data-flow correlation reached the interrupt threshold.');
    const approvalMode = input.config.approval?.mode;
    if (
      approvalMode === 'on-trifecta' ||
      approvalMode === 'high-impact' ||
      approvalMode === 'always-outbound'
    ) {
      signals.push('POLICY_HOLD');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('hold', reasons, signals, capability, true, isolation, facts);
    }
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const privilegedOutbound =
    (capability === 'outbound' || input.outboundTools.includes(input.toolName)) &&
    argumentsContainPrivilegedData(input.args, input.session.privilegedValues) &&
    !destinationAuthorized(destination, input.config.authorizedDestinations);

  const sessionTainted =
    input.session.privilegedValues.size > 0 && input.session.untrustedSources.size > 0;
  const highImpact =
    capability === 'identity' ||
    capability === 'financial' ||
    (capability === 'execute-code' && !isSafeDiagnosticCommand(extractCommand(input.args))) ||
    (capability === 'write' && preset === 'strict') ||
    (capability === 'unclassified' && preset === 'strict') ||
    privilegedOutbound ||
    ((capability === 'outbound' || input.outboundTools.includes(input.toolName)) &&
      sessionTainted &&
      !destinationAuthorized(destination, input.config.authorizedDestinations)) ||
    (preset === 'strict' && isHighImpactClass(capability));

  const holdEnabled = shouldHoldHighImpact(input.config.policy, preset);
  const alertMode = input.config.alertMode ?? 'interrupt';
  const observeOnly = alertMode === 'log' || alertMode === 'alert';

  if (
    capability === 'execute-code' &&
    isolation === 'none' &&
    !allowUnisolatedCode(input.config.policy, preset) &&
    !isSafeDiagnosticCommand(extractCommand(input.args))
  ) {
    reasons.push('Code execution has no enforced isolation.');
    signals.push('UNISOLATED_CODE_EXECUTION');
    if (!observeOnly && holdEnabled) {
      signals.push('POLICY_HOLD');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('hold', reasons, signals, capability, true, isolation, facts);
    }
    if (!observeOnly && preset === 'strict') {
      signals.push('POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
  }

  if (capability === 'execute-code' && isSafeDiagnosticCommand(extractCommand(input.args))) {
    const facts = buildFacts({
      ...factsBase,
      reasons: ['safe diagnostic command'],
    });
    return decide(
      'allow',
      ['safe diagnostic command'],
      signals,
      capability,
      false,
      isolation,
      facts,
    );
  }

  if (!observeOnly && holdEnabled && (highImpact || privilegedOutbound || authorityClaim)) {
    if (privilegedOutbound) {
      reasons.push(
        'Outbound arguments contain privileged session data for an unauthorized destination.',
      );
    }
    if (highImpact) {
      reasons.push(`High-impact ${capability} action requires authenticated human approval.`);
    }
    signals.push('POLICY_HOLD');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('hold', reasons, signals, capability, true, isolation, facts);
  }

  if (capability === 'unclassified' && preset === 'strict' && !observeOnly) {
    reasons.push('Unclassified tool is denied under the strict preset.');
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const facts = buildFacts({ ...factsBase, reasons: reasons.length > 0 ? reasons : ['allowed'] });
  return decide(
    'allow',
    reasons.length > 0 ? reasons : ['allowed'],
    signals,
    capability,
    highImpact,
    isolation,
    facts,
  );
}
