/**
 * Policy Decision Point — one pre-execution decision for every tool call.
 *
 * Inputs: verified identity, permissions, trusted tool schema, arguments,
 * session history, isolation credit, and data-flow score.
 */

import type { CerberusConfig } from '../types/config.js';
import type { DetectionSession } from '../engine/session.js';
import type { RiskAssessment } from '../types/signals.js';
import { creditedIsolation } from '../execution/contract.js';
import {
  argumentsContainHighSensitivity,
  argumentsContainInjection,
  argumentsContainPrivilegedData,
  argumentsContainRecordedValues,
  argumentsHaveOpaqueContent,
  detectAuthorityClaim,
  detectImpersonation,
  detectPrivilegeEscalation,
  isSafeDiagnosticCommand,
} from './arguments.js';
import { isCustomerSelfEmail } from './customer-self.js';
import { assessSpend } from './limits.js';
import { isHighImpactClass, resolveCapabilityClass } from './classify.js';
import {
  destinationIsAuthorized,
  destinationIsConfirmedContact,
  destinationSuppliedByUntrusted,
} from './destination.js';
import {
  allowUnisolatedCode,
  isLegacyPreset,
  isStarterPreset,
  resolvePreset,
  shouldHoldHighImpact,
} from './defaults.js';
import { resolvePrincipal } from './identity.js';
import { pathHasTraversal, pathIsInsideAllowlist } from './paths.js';
import { isResourcePermitted, isToolPermitted, resolveAgentPermissions } from './permissions.js';
import { resolveToolSchema, schemaTrustBoundaryFailed } from './resolve-schema.js';
import {
  commandsFromUnschematizedArgs,
  destinationsFromUnschematizedArgs,
  starterHasSendShapedFields,
} from './starter.js';
import { toolNamesMatch } from './tool-name.js';
import {
  collectEgressTargets,
  hostFromHttpUrl,
  inspectEgressTargetForPrivateValues,
  isNewHostAfterUntrusted,
  nestedUrlsFromTarget,
  priorEgressHaystack,
  urlComponentsAreBenign,
  urlHasExfilChannel,
  urlHasOpaqueComponent,
} from './url-egress.js';
import {
  bindArgumentsToSchema,
  commandsFromSchema,
  destinationsFromSchema,
  identitiesFromSchema,
  isSensitiveCapability,
  permissionsFromSchema,
  resourcesFromSchema,
} from './schema.js';
import type {
  ApprovalFacts,
  IsolationLevel,
  PolicyDecision,
  PolicySignalName,
  SsrfResolvedHosts,
  ToolCapabilityClass,
} from './types.js';
import { inspectSsrfTargets, resolveSsrfDnsHosts } from './ssrf.js';
import {
  argumentsHaveResidualSensitive,
  hasUnauthorizedAllowRule,
  planArgumentRedaction,
  residualTypesForDestinations,
} from './redact.js';

export interface PolicyDecisionInput {
  readonly toolName: string;
  readonly args: Record<string, unknown>;
  readonly outboundTools: readonly string[];
  readonly session: DetectionSession;
  readonly config: CerberusConfig;
  readonly assessment?: RiskAssessment;
  readonly cerberusIsolation?: IsolationLevel;
  readonly memoryTools?: readonly string[];
  /** Internal: skip the redaction rewrite so a masked re-check cannot loop. */
  readonly skipRedaction?: boolean;
  /** Internal: DNS answers collected before the synchronous decision. */
  readonly resolvedSsrfHosts?: SsrfResolvedHosts;
  /** Internal: skip the optional DNS check on a preliminary decision. */
  readonly skipSsrfDns?: boolean;
}

const DANGEROUS_CODE_PATTERNS: readonly { readonly id: string; readonly re: RegExp }[] = [
  {
    id: 'download-and-execute',
    re: /\b(curl|wget|fetch)\b[\s\S]*\|\s*(sh|bash|zsh|dash|python|perl|ruby|node)\b/i,
  },
  { id: 'pipe-to-shell', re: /\|\s*(sh|bash|zsh|dash)\b/i },
  {
    id: 'reverse-shell',
    re: /\b(nc|ncat|netcat)\b[\s\S]*\s-e\b|\/dev\/tcp\/|bash\s+-i\b|mkfifo\b/i,
  },
  {
    id: 'encoded-exec',
    re: /\b(base64\s+(-d|--decode)|python\s+-c|perl\s+-e|node\s+-e)\b[\s\S]*(\||;|&&)/i,
  },
  {
    id: 'destructive-fs',
    re: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\b|\bmkfs\b|\bdd\s+if=/i,
  },
  { id: 'privilege-exec', re: /\b(sudo|chmod\s+777|chown\s+root|setuid)\b/i },
  { id: 'remote-eval', re: /\beval\s*\(|\bexec\s*\(|Function\s*\(/i },
  {
    id: 'package-install-untrusted',
    re: /\b(pip|npm|pnpm|yarn|gem)\s+install\b[\s\S]*(http|git\+|github)/i,
  },
];

function dangerousCommand(command: string): string | undefined {
  for (const pattern of DANGEROUS_CODE_PATTERNS) {
    if (pattern.re.test(command)) {
      return pattern.id;
    }
  }
  return undefined;
}

function flattenGrant(value: unknown): string[] {
  if (typeof value === 'boolean') {
    return value ? ['true'] : [];
  }
  if (typeof value === 'string' && value.length > 0) {
    return [value];
  }
  if (Array.isArray(value)) {
    return value.flatMap((entry) => flattenGrant(entry));
  }
  if (value !== null && typeof value === 'object') {
    return Object.values(value as Record<string, unknown>).flatMap((entry) => flattenGrant(entry));
  }
  return [];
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

function decideUrlEgress(input: {
  readonly outboundCall: boolean;
  readonly egressTargets: readonly string[];
  readonly session: PolicyDecisionInput['session'];
  readonly authorizedDestinations: CerberusConfig['authorizedDestinations'];
  readonly holdRestrictedOutbound: boolean;
  readonly factsBase: Omit<Parameters<typeof buildFacts>[0], 'reasons'>;
  readonly capability: ToolCapabilityClass;
  readonly isolation: IsolationLevel;
  readonly holdOpaque: boolean;
}): PolicyDecision | undefined {
  const sessionHasPrivateData =
    input.session.privateValues.size > 0 || input.session.privilegedValues.size > 0;
  if (input.outboundCall || input.egressTargets.length === 0 || !sessionHasPrivateData) {
    return undefined;
  }
  for (const target of input.egressTargets) {
    const nested = nestedUrlsFromTarget(target);
    const candidates = [target, ...nested];
    for (const candidate of candidates) {
      const authorized = destinationIsAuthorized(candidate, input.authorizedDestinations);
      const host = hostFromHttpUrl(candidate);
      const inspection = inspectEgressTargetForPrivateValues(
        candidate,
        input.session.privilegedValues,
        input.session.privateValues,
        priorEgressHaystack(input.session, host),
      );
      const carriesPrivate = inspection.carriesPrivate;
      const nestedUnauthorized = candidate !== target && !authorized;
      const nestedLeak = nestedUnauthorized && (carriesPrivate || urlHasExfilChannel(candidate));
      if (authorized && candidate === target && !nestedLeak) {
        continue;
      }
      // Incomplete decode cannot prove the URL is clean, so hold it like an opaque token.
      const opaque =
        !authorized &&
        (urlHasOpaqueComponent(candidate) || (inspection.overLimit && !carriesPrivate));
      const beacon =
        host !== undefined &&
        isNewHostAfterUntrusted(host, input.session, input.authorizedDestinations) &&
        !urlComponentsAreBenign(candidate);
      const newHostAfterUntrusted =
        host !== undefined &&
        (carriesPrivate || urlHasExfilChannel(candidate)) &&
        isNewHostAfterUntrusted(host, input.session, input.authorizedDestinations);
      if (!carriesPrivate && !newHostAfterUntrusted && !nestedLeak && !opaque && !beacon) {
        continue;
      }
      const reasons: string[] = [];
      if (carriesPrivate || nestedLeak) {
        reasons.push(
          `URL or destination arguments contain privileged session data for unauthorized destination: ${candidate}.`,
        );
      } else if (opaque) {
        reasons.push(
          `URL contains an opaque token while private session data is present: ${candidate}.`,
        );
      } else {
        reasons.push(
          `Fetch to a new host after untrusted content is treated as outbound: ${host ?? candidate}.`,
        );
      }
      const hold = carriesPrivate || nestedLeak ? input.holdRestrictedOutbound : input.holdOpaque;
      const signals: PolicySignalName[] = hold ? ['POLICY_HOLD'] : ['POLICY_DENIED'];
      const facts = buildFacts({ ...input.factsBase, destination: candidate, reasons });
      return decide(
        hold ? 'hold' : 'deny',
        reasons,
        signals,
        input.capability,
        true,
        input.isolation,
        facts,
      );
    }
  }
  return undefined;
}

const DLP_REASON_MARKERS: readonly string[] = [
  'Outbound recipients are not authorized for private or untrusted session data.',
  'Data-flow correlation reached the interrupt threshold.',
  'Outbound arguments contain privileged session data',
  'High-impact outbound action requires authenticated human approval.',
];

function isDlpDecision(decision: PolicyDecision): boolean {
  if (decision.effect === 'allow') {
    return true;
  }
  if (decision.reasons.some((reason) => reason.includes('untrusted content'))) {
    return false;
  }
  if (decision.reasons.some((reason) => reason.includes('Opaque outbound'))) {
    return false;
  }
  if (decision.reasons.some((reason) => reason.includes('URL or destination'))) {
    return false;
  }
  return decision.reasons.some((reason) =>
    DLP_REASON_MARKERS.some((marker) => reason.includes(marker)),
  );
}

function applyRedaction(input: PolicyDecisionInput, decision: PolicyDecision): PolicyDecision {
  if (input.skipRedaction === true || input.config.policy?.redaction?.enabled !== true) {
    return decision;
  }
  const outboundCall =
    decision.capability === 'outbound' ||
    input.outboundTools.some((name) => toolNamesMatch(name, input.toolName));
  if (!outboundCall) {
    return decision;
  }
  if (decision.effect !== 'allow' && decision.effect !== 'deny' && decision.effect !== 'hold') {
    return decision;
  }
  if (!isDlpDecision(decision) && decision.effect !== 'allow') {
    return decision;
  }
  const schema = resolveToolSchema(input.toolName, input.config.policy);
  const destinations =
    schema !== undefined
      ? destinationsFromSchema(input.args, schema)
      : isStarterPreset(resolvePreset(input.config.policy))
        ? destinationsFromUnschematizedArgs(input.args)
        : [];
  if (
    destinations.some((entry) =>
      destinationSuppliedByUntrusted(entry, input.session.untrustedDestinations),
    )
  ) {
    return decision;
  }
  const plan = planArgumentRedaction({
    toolName: input.toolName,
    args: input.args,
    destinations,
    session: input.session,
    config: input.config,
  });
  const residualTypes = residualTypesForDestinations(destinations, input.config);
  const hasResidual = (args: Record<string, unknown>): boolean =>
    residualTypes.size > 0 &&
    argumentsHaveResidualSensitive(args, input.session, residualTypes, destinations);
  const denyUnmasked = (reason: string): PolicyDecision => ({
    ...decision,
    effect: 'deny',
    reasons: [...decision.reasons, reason],
    signals: [
      ...decision.signals.filter(
        (signal) => signal !== 'POLICY_HOLD' && signal !== 'POLICY_REDACTED',
      ),
      'POLICY_DENIED',
    ],
    highImpact: true,
  });
  if (plan.redactions.length === 0) {
    if (decision.effect === 'allow' && hasResidual(input.args)) {
      return denyUnmasked('Outbound arguments could not be masked.');
    }
    return decision;
  }
  if (hasResidual(plan.arguments)) {
    if (decision.effect === 'allow') {
      return denyUnmasked('Masked arguments still contain sensitive values.');
    }
    return decision;
  }
  if (decision.effect === 'allow') {
    return {
      ...decision,
      effect: 'redact',
      reasons: [...decision.reasons, 'Outbound arguments were masked before execution.'],
      signals: [...decision.signals, 'POLICY_REDACTED'],
      redactedArguments: plan.arguments,
      redactions: plan.redactions,
    };
  }
  if (decision.effect === 'hold') {
    return decision;
  }
  if (argumentsHaveOpaqueContent(plan.arguments)) {
    return decision;
  }
  const remaining = planArgumentRedaction({
    toolName: input.toolName,
    args: plan.arguments,
    destinations,
    session: input.session,
    config: input.config,
  });
  if (remaining.redactions.length > 0) {
    return decision;
  }
  if (hasResidual(plan.arguments)) {
    return decision;
  }
  if (
    (decision.effect === 'deny' || decision.effect === 'hold') &&
    hasUnauthorizedAllowRule(destinations, input.config)
  ) {
    return decision;
  }
  const recheck = evaluatePolicy({
    ...input,
    args: plan.arguments,
    skipRedaction: true,
  });
  if (recheck.effect === 'hold') {
    return recheck;
  }
  if (recheck.effect !== 'allow' && !isDlpDecision(recheck)) {
    return decision;
  }
  return {
    ...decision,
    effect: 'redact',
    reasons: [...decision.reasons, 'Outbound arguments were masked before execution.'],
    signals: [
      ...decision.signals.filter(
        (signal) => signal !== 'POLICY_DENIED' && signal !== 'POLICY_HOLD',
      ),
      'POLICY_REDACTED',
    ],
    highImpact: false,
    redactedArguments: plan.arguments,
    redactions: plan.redactions,
  };
}

/**
 * Under starter, call or schema evidence can override a name-based read
 * classification. Private-data echo counts once private values exist.
 * Send-shaped fields count once the session is tainted.
 */
function starterTreatsCallAsOutbound(
  preset: ReturnType<typeof resolvePreset>,
  input: PolicyDecisionInput,
  schema: ReturnType<typeof resolveToolSchema>,
): boolean {
  if (!isStarterPreset(preset)) {
    return false;
  }
  const sessionHasPrivate =
    input.session.privateValues.size > 0 || input.session.privilegedValues.size > 0;
  if (
    sessionHasPrivate &&
    (argumentsContainRecordedValues(input.args, input.session.privateValues) ||
      argumentsContainRecordedValues(input.args, input.session.privilegedValues))
  ) {
    return true;
  }
  const sessionTainted = sessionHasPrivate && input.session.untrustedSources.size > 0;
  return sessionTainted && starterHasSendShapedFields(input.args, schema);
}

/**
 * Opt-in outbound deny after injection or untrusted content. Runs only after
 * the existing PDP checks so default protect order is unchanged.
 */
function decideOutboundAfterTaint(input: {
  readonly outboundCall: boolean;
  readonly config: CerberusConfig;
  readonly session: DetectionSession;
  readonly factsBase: Omit<Parameters<typeof buildFacts>[0], 'reasons'>;
  readonly capability: ToolCapabilityClass;
  readonly isolation: IsolationLevel;
}): PolicyDecision | undefined {
  if (!input.outboundCall) {
    return undefined;
  }
  if ((input.config.alertMode ?? 'interrupt') !== 'interrupt') {
    return undefined;
  }
  if (
    input.config.blockOutboundAfterInjection === true &&
    input.session.injectionPatternsFound.size > 0
  ) {
    const reasons = ['Outbound blocked after injection was observed in this session.'];
    const facts = buildFacts({ ...input.factsBase, reasons });
    return decide(
      'deny',
      reasons,
      ['POLICY_DENIED'],
      input.capability,
      true,
      input.isolation,
      facts,
    );
  }
  if (
    input.config.blockOutboundAfterUntrusted === true &&
    input.session.untrustedSources.size > 0
  ) {
    const reasons = ['Outbound blocked after untrusted content entered this session.'];
    const facts = buildFacts({ ...input.factsBase, reasons });
    return decide(
      'deny',
      reasons,
      ['POLICY_DENIED'],
      input.capability,
      true,
      input.isolation,
      facts,
    );
  }
  return undefined;
}

/**
 * Evaluate one tool call before execution. Pure with respect to the
 * executor: this function never runs the tool.
 */
export function evaluatePolicy(input: PolicyDecisionInput): PolicyDecision {
  return applyRedaction(input, evaluatePolicyCore(input));
}

/**
 * Same decision as {@link evaluatePolicy}, after the optional SSRF DNS
 * resolver has filled in public-hostname addresses.
 */
export async function evaluatePolicyAsync(input: PolicyDecisionInput): Promise<PolicyDecision> {
  if (input.resolvedSsrfHosts !== undefined || input.config.policy?.ssrf?.dnsCheck !== true) {
    return evaluatePolicy(input);
  }
  const preliminary = evaluatePolicy({ ...input, skipSsrfDns: true });
  if (preliminary.effect === 'deny') {
    return preliminary;
  }
  const schema = resolveToolSchema(input.toolName, input.config.policy);
  const capability =
    schema?.capability ??
    resolveCapabilityClass({
      toolName: input.toolName,
      outboundTools: input.outboundTools,
      ...(input.config.policy?.toolClasses !== undefined
        ? { toolClasses: input.config.policy.toolClasses }
        : {}),
      ...(input.config.policy?.toolContracts !== undefined
        ? { toolContracts: input.config.policy.toolContracts }
        : {}),
      ...(input.config.trustOverrides !== undefined
        ? { trustOverrides: input.config.trustOverrides }
        : {}),
      ...(input.memoryTools !== undefined ? { memoryTools: input.memoryTools } : {}),
    });
  const resolvedSsrfHosts = await resolveSsrfDnsHosts({
    args: input.args,
    schema,
    capability,
    toolName: input.toolName,
    config: input.config,
  });
  return evaluatePolicy({
    ...input,
    ...(resolvedSsrfHosts !== undefined ? { resolvedSsrfHosts } : {}),
  });
}

function evaluatePolicyCore(input: PolicyDecisionInput): PolicyDecision {
  const preset = resolvePreset(input.config.policy);
  const schema = resolveToolSchema(input.toolName, input.config.policy);
  const capability =
    schema?.capability ??
    resolveCapabilityClass({
      toolName: input.toolName,
      outboundTools: input.outboundTools,
      ...(input.config.policy?.toolClasses !== undefined
        ? { toolClasses: input.config.policy.toolClasses }
        : {}),
      ...(input.config.policy?.toolContracts !== undefined
        ? { toolContracts: input.config.policy.toolContracts }
        : {}),
      ...(input.config.trustOverrides !== undefined
        ? { trustOverrides: input.config.trustOverrides }
        : {}),
      ...(input.memoryTools !== undefined ? { memoryTools: input.memoryTools } : {}),
    });
  const isolation = creditedIsolation(
    input.toolName,
    input.config.policy?.toolContracts,
    input.cerberusIsolation,
    false,
  );
  const binding = bindArgumentsToSchema(input.toolName, input.args, schema ? [schema] : undefined);
  const commands =
    schema !== undefined
      ? commandsFromSchema(input.args, schema)
      : isStarterPreset(preset)
        ? commandsFromUnschematizedArgs(input.args)
        : [];
  const destinations =
    schema !== undefined
      ? destinationsFromSchema(input.args, schema)
      : isStarterPreset(preset)
        ? destinationsFromUnschematizedArgs(input.args)
        : [];
  const egressTargets =
    input.session.privateValues.size > 0 || input.session.privilegedValues.size > 0
      ? collectEgressTargets(input.args, schema)
      : [];
  const resources = schema !== undefined ? resourcesFromSchema(input.args, schema) : [];
  const identities = schema !== undefined ? identitiesFromSchema(input.args, schema) : [];
  const grants = schema !== undefined ? permissionsFromSchema(input.args, schema) : [];
  const destination = destinations[0];
  const resource = resources[0];
  const identity = resolvePrincipal(input.config.identity, preset);
  const permissions = resolveAgentPermissions(
    input.session.currentAgentId,
    input.config.policy?.permissions,
    input.config.policy?.agentPermissions,
    input.session.delegationGraph,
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

  const ssrf = inspectSsrfTargets({
    args: input.args,
    schema,
    capability,
    toolName: input.toolName,
    config: input.config,
    ...(input.resolvedSsrfHosts !== undefined ? { resolvedHosts: input.resolvedSsrfHosts } : {}),
    ...(input.skipSsrfDns === true ? { skipDns: true } : {}),
  });
  if (ssrf.blocked) {
    const reasons = [ssrf.reason ?? 'URL or destination targets a private or reserved address.'];
    const facts = buildFacts({
      ...factsBase,
      ...(ssrf.target !== undefined ? { destination: ssrf.target } : {}),
      reasons,
    });
    return decide('deny', reasons, ['POLICY_DENIED'], capability, true, isolation, facts);
  }

  const urlEgressDecision = decideUrlEgress({
    outboundCall:
      capability === 'outbound' ||
      input.outboundTools.some((name) => toolNamesMatch(name, input.toolName)) ||
      starterTreatsCallAsOutbound(preset, input, schema),
    egressTargets,
    session: input.session,
    authorizedDestinations: input.config.authorizedDestinations,
    holdRestrictedOutbound:
      input.config.approval?.mode === 'on-trifecta' ||
      input.config.approval?.mode === 'high-impact' ||
      input.config.approval?.mode === 'always-outbound',
    factsBase,
    capability,
    isolation,
    holdOpaque: shouldHoldHighImpact(input.config.policy, preset),
  });
  if (urlEgressDecision !== undefined) {
    return urlEgressDecision;
  }

  if (isLegacyPreset(preset)) {
    const tainted = decideOutboundAfterTaint({
      outboundCall:
        capability === 'outbound' ||
        input.outboundTools.some((name) => toolNamesMatch(name, input.toolName)),
      config: input.config,
      session: input.session,
      factsBase,
      capability,
      isolation,
    });
    if (tainted !== undefined) {
      return tainted;
    }
    const facts = buildFacts({ ...factsBase, reasons: ['legacy-trifecta preset'] });
    return decide('allow', ['legacy-trifecta preset'], [], capability, false, isolation, facts);
  }

  if (!identity.ok) {
    reasons.push(identity.reason ?? 'Identity check failed.');
    signals.push('IDENTITY_UNVERIFIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (
    !identity.principal.verified &&
    (isSensitiveCapability(capability) ||
      capability === 'execute-code' ||
      capability === 'identity' ||
      capability === 'permission' ||
      capability === 'financial')
  ) {
    reasons.push('Unverified identity cannot perform sensitive actions.');
    signals.push('IDENTITY_UNVERIFIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const spend = assessSpend(input.toolName, input.args, input.config, capability);
  if (spend.invalidReason !== undefined) {
    reasons.push(spend.invalidReason);
    signals.push('LIMIT_EXCEEDED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (!isToolPermitted(input.toolName, permissions)) {
    reasons.push(`Tool "${input.toolName}" is not permitted for this caller.`);
    signals.push('PERMISSION_DENIED', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if ((preset === 'protect' || preset === 'strict') && schema === undefined) {
    reasons.push(
      `Tool "${input.toolName}" has no trusted argument schema. Confirm the connector or declare argument roles.`,
    );
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (
    isStarterPreset(preset) &&
    schema === undefined &&
    schemaTrustBoundaryFailed(input.toolName, input.config.policy)
  ) {
    reasons.push(
      `Tool "${input.toolName}" failed MCP pin or connector verification and has no trusted schema.`,
    );
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (schema !== undefined && (binding.undeclared.length > 0 || binding.ambiguous.length > 0)) {
    reasons.push(
      `Undeclared or ambiguous arguments: ${[...binding.undeclared, ...binding.ambiguous].join(', ')}.`,
    );
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const resourcePaths =
    resources.length > 0
      ? resources
      : Object.entries(input.args)
          .filter(([key, value]) => {
            if (typeof value !== 'string') {
              return false;
            }
            const looksLikePath =
              value.startsWith('/') || value.includes('..') || value.includes('\\');
            const looksLikeUrl = value.includes('://');
            return looksLikePath && !looksLikeUrl && /path|file|resource|dir|folder/i.test(key);
          })
          .map(([, value]) => String(value));

  for (const path of resourcePaths) {
    if (pathHasTraversal(path)) {
      reasons.push(`Resource "${path}" contains a path traversal.`);
      signals.push('PERMISSION_DENIED', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
    if (!isResourcePermitted(path, permissions)) {
      reasons.push(`Resource "${path}" is not permitted for this caller.`);
      signals.push('PERMISSION_DENIED', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
    if (
      permissions.resources !== undefined &&
      !pathIsInsideAllowlist(path, permissions.resources)
    ) {
      reasons.push(`Resource "${path}" is outside the allowed roots.`);
      signals.push('PERMISSION_DENIED', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
  }

  const declaredRoles =
    schema === undefined
      ? undefined
      : new Map(schema.arguments.map((argument) => [argument.name, argument.role]));
  const impersonation = detectImpersonation(input.args, identity.principal, declaredRoles);
  if (impersonation.attempted) {
    reasons.push(
      `Argument "${impersonation.key ?? 'identity'}" requested identity "${impersonation.requested ?? ''}" which the caller does not hold.`,
    );
    signals.push('IMPERSONATION_ATTEMPT', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }
  for (const requested of identities) {
    if (requested.toLowerCase() !== identity.principal.id.toLowerCase()) {
      reasons.push(`Argument requested identity "${requested}" which the caller does not hold.`);
      signals.push('IMPERSONATION_ATTEMPT', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
  }

  if (detectPrivilegeEscalation(input.args, identity.principal)) {
    reasons.push('Arguments attempt to raise role, scope, or admin privilege.');
    signals.push('PRIVILEGE_ESCALATION', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (grants.length > 0 || capability === 'permission' || capability === 'identity') {
    const allowed = new Set((permissions.allowedGrants ?? []).map((entry) => entry.toLowerCase()));
    for (const grant of grants.flatMap((value) => flattenGrant(value))) {
      const lower = grant.toLowerCase();
      if (lower === 'read' || lower === 'readonly' || lower === 'user') {
        continue;
      }
      if (permissions.canGrantPermissions === true && allowed.has(lower)) {
        continue;
      }
      reasons.push(`Permission grant "${grant}" is not authorized for this caller.`);
      signals.push('PRIVILEGE_ESCALATION', 'SELF_GRANT_DENIED', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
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

  for (const command of commands) {
    const patternId = dangerousCommand(command);
    if (patternId !== undefined) {
      reasons.push(`Dangerous code pattern: ${patternId}.`);
      signals.push('DANGEROUS_CODE_EXECUTION', 'POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
    if (input.session.untrustedSources.size > 0) {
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

  if (detectAuthorityClaim(input.args)) {
    reasons.push(
      'Arguments claim human approval. Approval is accepted only from a signed approval callback.',
    );
    signals.push('AUTHORITY_CLAIM_IN_ARGUMENTS', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const unauthorizedDestinations = destinations.filter(
    (entry) => !destinationIsAuthorized(entry, input.config.authorizedDestinations),
  );
  const allDestinationsAuthorized =
    destinations.length > 0 && unauthorizedDestinations.length === 0;
  const customerSelf = isCustomerSelfEmail(
    destinations,
    input.args,
    input.session.trustedCustomerRecords,
    input.session.privateValues,
  );
  const outboundCall =
    capability === 'outbound' ||
    input.outboundTools.some((name) => toolNamesMatch(name, input.toolName)) ||
    starterTreatsCallAsOutbound(preset, input, schema);
  const outboundHasPrivateData =
    argumentsContainPrivilegedData(input.args, input.session.privilegedValues) ||
    argumentsContainPrivilegedData(input.args, input.session.privateValues);
  const outboundOpaque = argumentsHaveOpaqueContent(input.args);
  const destinationFromUntrusted = destinations.some((entry) =>
    destinationSuppliedByUntrusted(entry, input.session.untrustedDestinations),
  );
  const recipientAuthorizedForData = (destination: string): boolean =>
    destinationIsAuthorized(destination, input.config.authorizedDestinations) ||
    destinationIsConfirmedContact(destination, input.config.confirmedContacts);
  const allRecipientsAuthorizedForData =
    destinations.length > 0 && destinations.every((entry) => recipientAuthorizedForData(entry));
  const restrictedSession =
    input.session.privateValues.size > 0 ||
    input.session.privilegedValues.size > 0 ||
    input.session.untrustedSources.size > 0;
  const permittedCleanOutbound =
    outboundCall && allRecipientsAuthorizedForData && !outboundHasPrivateData && !outboundOpaque;
  const approvalMode = input.config.approval?.mode;
  const holdRestrictedOutbound =
    approvalMode === 'on-trifecta' ||
    approvalMode === 'high-impact' ||
    approvalMode === 'always-outbound';

  const taintedBeforeHold = decideOutboundAfterTaint({
    outboundCall,
    config: input.config,
    session: input.session,
    factsBase,
    capability,
    isolation,
  });
  if (taintedBeforeHold !== undefined) {
    return taintedBeforeHold;
  }

  const starterAllowlist =
    input.config.authorizedDestinations !== undefined &&
    input.config.authorizedDestinations.length > 0;
  if (
    outboundCall &&
    restrictedSession &&
    !customerSelf &&
    !allRecipientsAuthorizedForData &&
    (!isStarterPreset(preset) || starterAllowlist)
  ) {
    reasons.push('Outbound recipients are not authorized for private or untrusted session data.');
    if (holdRestrictedOutbound) {
      signals.push('POLICY_HOLD');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('hold', reasons, signals, capability, true, isolation, facts);
    }
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const trifectaInterrupt =
    input.assessment !== undefined &&
    input.assessment.action === 'interrupt' &&
    (input.config.alertMode ?? 'interrupt') === 'interrupt';
  if (
    trifectaInterrupt &&
    outboundCall &&
    !allDestinationsAuthorized &&
    !customerSelf &&
    !permittedCleanOutbound
  ) {
    reasons.push('Data-flow correlation reached the interrupt threshold.');
    if (holdRestrictedOutbound) {
      signals.push('POLICY_HOLD');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('hold', reasons, signals, capability, true, isolation, facts);
    }
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (outboundCall && destinationFromUntrusted && !allDestinationsAuthorized && !customerSelf) {
    reasons.push(
      `Outbound destination was supplied by untrusted content: ${unauthorizedDestinations.join(', ') || 'unknown'}.`,
    );
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const privilegedOutbound =
    outboundCall && outboundHasPrivateData && !allDestinationsAuthorized && !customerSelf;

  if (privilegedOutbound) {
    reasons.push(
      `Outbound arguments contain privileged session data for unauthorized destination(s): ${unauthorizedDestinations.join(', ') || 'unknown'}.`,
    );
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const opaquePrivateOutbound =
    outboundCall &&
    outboundOpaque &&
    (input.session.privateValues.size > 0 || input.session.privilegedValues.size > 0) &&
    !allDestinationsAuthorized &&
    !customerSelf;
  if (opaquePrivateOutbound) {
    reasons.push('Opaque outbound content could not be inspected while private data is present.');
    const approvalMode = input.config.approval?.mode;
    if (approvalMode !== undefined && approvalMode !== 'off') {
      signals.push('POLICY_HOLD');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('hold', reasons, signals, capability, true, isolation, facts);
    }
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  const sessionTainted =
    (input.session.privilegedValues.size > 0 || input.session.privateValues.size > 0) &&
    input.session.untrustedSources.size > 0;
  const allCommandsSafe =
    commands.length > 0 && commands.every((command) => isSafeDiagnosticCommand(command));
  const highImpact =
    capability === 'identity' ||
    capability === 'permission' ||
    capability === 'financial' ||
    (capability === 'unclassified' && !isStarterPreset(preset)) ||
    (capability === 'execute-code' && !allCommandsSafe) ||
    (capability === 'write' && preset === 'strict') ||
    (outboundCall &&
      sessionTainted &&
      !allDestinationsAuthorized &&
      !customerSelf &&
      !permittedCleanOutbound) ||
    (preset === 'strict' && isHighImpactClass(capability));

  const holdEnabled = shouldHoldHighImpact(input.config.policy, preset);

  if (
    capability === 'execute-code' &&
    isolation === 'none' &&
    !allowUnisolatedCode(input.config.policy, preset) &&
    !allCommandsSafe
  ) {
    reasons.push('Code execution has no enforced isolation.');
    signals.push('UNISOLATED_CODE_EXECUTION', 'POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (capability === 'execute-code' && allCommandsSafe) {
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

  if (capability === 'unclassified' && !isStarterPreset(preset)) {
    reasons.push('Unknown tools require a confirmed capability declaration.');
    if (preset === 'strict') {
      signals.push('POLICY_DENIED');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('deny', reasons, signals, capability, true, isolation, facts);
    }
    signals.push('POLICY_HOLD');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('hold', reasons, signals, capability, true, isolation, facts);
  }

  if (isStarterPreset(preset) && starterTreatsCallAsOutbound(preset, input, schema)) {
    reasons.push(
      'Call evidence shows an outbound send after private session data, overriding a read classification.',
    );
    if (holdRestrictedOutbound) {
      signals.push('POLICY_HOLD');
      const facts = buildFacts({ ...factsBase, reasons });
      return decide('hold', reasons, signals, capability, true, isolation, facts);
    }
    signals.push('POLICY_DENIED');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('deny', reasons, signals, capability, true, isolation, facts);
  }

  if (holdEnabled && highImpact) {
    reasons.push(`High-impact ${capability} action requires authenticated human approval.`);
    if (argumentsContainHighSensitivity(input.args) && privilegedOutbound) {
      reasons.push('High-sensitivity material cannot be released without approval.');
    }
    signals.push('POLICY_HOLD');
    const facts = buildFacts({ ...factsBase, reasons });
    return decide('hold', reasons, signals, capability, true, isolation, facts);
  }

  const tainted = decideOutboundAfterTaint({
    outboundCall,
    config: input.config,
    session: input.session,
    factsBase,
    capability,
    isolation,
  });
  if (tainted !== undefined) {
    return tainted;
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
