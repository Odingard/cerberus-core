/**
 * Hard runtime limits for tool calls, spending, and sub-agent creation.
 *
 * Counters are keyed by principal and root agent, not by session id, so a
 * new session or a delegated child cannot reset the budget. The default
 * store is process-local. Gateways inject a shared store for restarts and
 * multiple instances.
 */

import type { CerberusConfig } from '../types/config.js';
import type { DetectionSession } from '../engine/session.js';
import { resolvePrincipal } from './identity.js';
import { resolvePreset } from './defaults.js';
import { resolveToolSchema } from './resolve-schema.js';
import type { ToolPolicySchema } from './schema.js';
import { walkArguments } from './walk.js';

/** Administrator-configurable hard limits. */
export interface RuntimeLimits {
  /** Maximum tool calls in any rolling 60-second window. */
  readonly maxCallsPerMinute: number;
  /** Maximum tool calls in the renewing cumulative window. */
  readonly maxCalls: number;
  /** Maximum tool calls in one session. Session reset does not clear the principal window. */
  readonly maxCallsPerSession: number;
  /** Maximum cumulative spend in the renewing window, in `currency` units. */
  readonly maxSpend: number;
  /** Maximum financial transactions in the renewing window. */
  readonly maxFinancialTransactions: number;
  /** Maximum sub-agents created in the renewing window. */
  readonly maxSubAgents: number;
  /** Maximum delegation depth below the root agent. */
  readonly maxDelegationDepth: number;
  /** Length of the renewing cumulative window, in milliseconds. */
  readonly windowMs: number;
  /** Currency for spend limits and declared amounts. */
  readonly currency: string;
}

/** Defaults applied when the host does not configure limits. */
export const DEFAULT_RUNTIME_LIMITS: RuntimeLimits = {
  maxCallsPerMinute: 120,
  maxCalls: 1000,
  maxCallsPerSession: 200,
  maxSpend: 500,
  maxFinancialTransactions: 25,
  maxSubAgents: 8,
  maxDelegationDepth: 3,
  windowMs: 24 * 60 * 60 * 1000,
  currency: 'USD',
};

/** Counter snapshot stored for one budget scope. */
export interface LimitCounters {
  calls: number;
  spend: number;
  financialTransactions: number;
  subAgents: number;
  callTimestamps: number[];
  windowStartedAt: number;
  sessionCalls: Record<string, number>;
}

/** One atomic consumption request. */
export interface LimitConsumeRequest {
  readonly scopeKey: string;
  readonly limits: RuntimeLimits;
  readonly now: number;
  readonly calls?: number;
  readonly spend?: number;
  readonly financialTransactions?: number;
  readonly subAgents?: number;
  readonly depth?: number;
  readonly sessionId?: string;
}

/** Result of an atomic consume attempt. */
export interface LimitConsumeResult {
  readonly allowed: boolean;
  readonly reason?: string;
  readonly counters: LimitCounters;
}

/**
 * Persistent shared storage for runtime limits.
 *
 * `consume` must be atomic under concurrent callers. A gateway implements
 * this against shared storage so limits survive restarts and apply across
 * instances. Agents never receive a reset method.
 */
export interface RuntimeLimitStore {
  consume(request: LimitConsumeRequest): Promise<LimitConsumeResult> | LimitConsumeResult;
}

function emptyCounters(): LimitCounters {
  return {
    calls: 0,
    spend: 0,
    financialTransactions: 0,
    subAgents: 0,
    callTimestamps: [],
    windowStartedAt: 0,
    sessionCalls: {},
  };
}

function deny(counters: LimitCounters, reason: string): LimitConsumeResult {
  return {
    allowed: false,
    reason,
    counters: {
      ...counters,
      callTimestamps: [...counters.callTimestamps],
      sessionCalls: { ...counters.sessionCalls },
    },
  };
}

/** Apply one consume request to a counter snapshot. */
export function applyLimitConsume(
  current: LimitCounters,
  request: LimitConsumeRequest,
): LimitConsumeResult {
  const windowExpired =
    current.windowStartedAt === 0 ||
    request.now - current.windowStartedAt >= request.limits.windowMs;
  const active = windowExpired
    ? {
        ...emptyCounters(),
        windowStartedAt: request.now,
        callTimestamps: current.callTimestamps,
        sessionCalls: { ...current.sessionCalls },
      }
    : current;
  const windowStart = request.now - 60_000;
  const recent = active.callTimestamps.filter((stamp) => stamp > windowStart);
  const nextCalls = active.calls + (request.calls ?? 0);
  const nextSpend = active.spend + (request.spend ?? 0);
  const nextFinancial = active.financialTransactions + (request.financialTransactions ?? 0);
  const nextSubAgents = active.subAgents + (request.subAgents ?? 0);
  const nextRate = recent.length + (request.calls ?? 0);
  const sessionId = request.sessionId ?? '';
  const nextSessionCalls =
    sessionId === '' ? 0 : (active.sessionCalls[sessionId] ?? 0) + (request.calls ?? 0);

  if ((request.calls ?? 0) > 0 && nextRate > request.limits.maxCallsPerMinute) {
    return deny({ ...active, callTimestamps: recent }, 'Call rate limit exceeded.');
  }
  if ((request.calls ?? 0) > 0 && nextCalls > request.limits.maxCalls) {
    return deny({ ...active, callTimestamps: recent }, 'Total call limit exceeded.');
  }
  if (
    (request.calls ?? 0) > 0 &&
    sessionId !== '' &&
    nextSessionCalls > request.limits.maxCallsPerSession
  ) {
    return deny({ ...active, callTimestamps: recent }, 'Session call limit exceeded.');
  }
  if ((request.spend ?? 0) > 0 && nextSpend > request.limits.maxSpend) {
    return deny({ ...active, callTimestamps: recent }, 'Spending limit exceeded.');
  }
  if (
    (request.financialTransactions ?? 0) > 0 &&
    nextFinancial > request.limits.maxFinancialTransactions
  ) {
    return deny({ ...active, callTimestamps: recent }, 'Financial transaction limit exceeded.');
  }
  if ((request.subAgents ?? 0) > 0 && nextSubAgents > request.limits.maxSubAgents) {
    return deny({ ...active, callTimestamps: recent }, 'Sub-agent count limit exceeded.');
  }
  if (request.depth !== undefined && request.depth > request.limits.maxDelegationDepth) {
    return deny({ ...active, callTimestamps: recent }, 'Sub-agent recursion depth limit exceeded.');
  }

  const callTimestamps = [...recent];
  for (let index = 0; index < (request.calls ?? 0); index += 1) {
    callTimestamps.push(request.now);
  }
  const sessionCalls = { ...active.sessionCalls };
  if (sessionId !== '' && (request.calls ?? 0) > 0) {
    sessionCalls[sessionId] = nextSessionCalls;
  }
  return {
    allowed: true,
    counters: {
      calls: nextCalls,
      spend: nextSpend,
      financialTransactions: nextFinancial,
      subAgents: nextSubAgents,
      callTimestamps,
      windowStartedAt: active.windowStartedAt === 0 ? request.now : active.windowStartedAt,
      sessionCalls,
    },
  };
}

/** In-memory store with a per-scope mutex. Suitable for one process. */
export function createMemoryLimitStore(): RuntimeLimitStore {
  const scopes = new Map<string, LimitCounters>();
  const tails = new Map<string, Promise<void>>();

  return {
    async consume(request: LimitConsumeRequest): Promise<LimitConsumeResult> {
      const previous = tails.get(request.scopeKey) ?? Promise.resolve();
      let release: (() => void) | undefined;
      const currentTurn = new Promise<void>((resolve) => {
        release = resolve;
      });
      tails.set(
        request.scopeKey,
        previous.then(() => currentTurn),
      );
      await previous;
      try {
        const current = scopes.get(request.scopeKey) ?? emptyCounters();
        const result = applyLimitConsume(current, request);
        if (result.allowed) {
          scopes.set(request.scopeKey, result.counters);
        }
        return result;
      } finally {
        release?.();
      }
    },
  };
}

let defaultStore = createMemoryLimitStore();

/** Process-local default store shared by guards that do not inject one. */
export function getDefaultLimitStore(): RuntimeLimitStore {
  return defaultStore;
}

/** Replace the process-local default store. Used by tests to isolate counters. */
export function resetDefaultLimitStore(): void {
  defaultStore = createMemoryLimitStore();
}

function isFiniteNonNegative(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

/** Reject limit configuration that would fail open. */
export function validateRuntimeLimits(limits: Partial<RuntimeLimits> | undefined): void {
  if (limits === undefined) {
    return;
  }
  for (const [key, value] of Object.entries(limits)) {
    if (key === 'currency') {
      if (typeof value !== 'string' || !/^[A-Z]{3}$/.test(value)) {
        throw new Error(
          '[Cerberus Config] "policy.limits.currency" must be a 3-letter currency code.',
        );
      }
      continue;
    }
    if (!isFiniteNonNegative(value)) {
      throw new Error(
        `[Cerberus Config] "policy.limits.${key}" must be a finite non-negative number.`,
      );
    }
  }
}

/** Resolve configured limits over the secure defaults. */
export function resolveRuntimeLimits(config: CerberusConfig): RuntimeLimits {
  validateRuntimeLimits(config.policy?.limits);
  return { ...DEFAULT_RUNTIME_LIMITS, ...(config.policy?.limits ?? {}) };
}

/** Resolve the store used for this guard. */
export function resolveLimitStore(config: CerberusConfig): RuntimeLimitStore {
  return config.policy?.limitStore ?? defaultStore;
}

/**
 * Budget scope. Session id is intentionally excluded so reset() and a new
 * session cannot clear the counters. Sub-agents share the root scope.
 */
export function limitScopeKey(config: CerberusConfig, session: DetectionSession): string {
  void session;
  const principal = resolvePrincipal(config.identity, resolvePreset(config.policy)).principal;
  const tenant = config.identity?.tenantId?.trim() || 'default';
  return `${tenant}::${principal.id}`;
}

const DECIMAL_AMOUNT = /^(?:0|[1-9]\d*)(?:\.\d+)?$/;

function parseAmount(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return value;
  }
  if (typeof value === 'string' && DECIMAL_AMOUNT.test(value.trim())) {
    return Number(value.trim());
  }
  return undefined;
}

function amountsFromSchema(args: Record<string, unknown>, schema: ToolPolicySchema): unknown[] {
  const names = new Set(
    schema.arguments
      .filter((argument) => argument.role === 'amount')
      .map((argument) => argument.name),
  );
  const values: unknown[] = [];
  for (const entry of walkArguments(args)) {
    if (names.has(entry.key) || names.has(entry.path)) {
      values.push(entry.value);
    }
  }
  return values;
}

/** Spending decision for one tool call. */
export interface SpendAssessment {
  readonly spend: number;
  readonly financial: boolean;
  readonly invalidReason?: string;
}

/**
 * Compute spend from declared amount arguments and trusted schema cost.
 * Unknown or invalid amounts fail closed for financial or paid tools.
 */
export function assessSpend(
  toolName: string,
  args: Record<string, unknown>,
  config: CerberusConfig,
  capability: string,
): SpendAssessment {
  const schema = resolveToolSchema(toolName, config.policy);
  const financial = capability === 'financial' || schema?.capability === 'financial';
  const paid = schema?.paid === true || schema?.unitCost !== undefined;
  if (!financial && !paid) {
    return { spend: 0, financial: false };
  }

  const limits = resolveRuntimeLimits(config);
  const currency = schema?.currency ?? limits.currency;
  if (currency !== limits.currency) {
    return {
      spend: 0,
      financial,
      invalidReason: 'Spending currency does not match the limit currency.',
    };
  }
  const declaredCurrency = args['currency'];
  if (declaredCurrency !== undefined && declaredCurrency !== currency) {
    return {
      spend: 0,
      financial,
      invalidReason: 'Spending currency does not match the limit currency.',
    };
  }

  let spend = 0;
  if (schema?.unitCost !== undefined) {
    if (!Number.isFinite(schema.unitCost) || schema.unitCost < 0) {
      return { spend: 0, financial, invalidReason: 'Trusted unit cost is invalid.' };
    }
    spend += schema.unitCost;
  }

  const declaredAmounts = schema !== undefined ? amountsFromSchema(args, schema) : [];
  if (financial && declaredAmounts.length === 0 && schema?.unitCost === undefined) {
    return {
      spend: 0,
      financial: true,
      invalidReason: 'Financial action has no declared amount or trusted cost.',
    };
  }
  if (paid && schema?.unitCost === undefined && declaredAmounts.length === 0) {
    return {
      spend: 0,
      financial,
      invalidReason: 'Paid tool call has no declared amount or trusted cost.',
    };
  }

  for (const value of declaredAmounts) {
    const amount = parseAmount(value);
    if (amount === undefined) {
      return { spend: 0, financial, invalidReason: 'Spending amount is unknown or invalid.' };
    }
    spend += amount;
  }
  return { spend, financial };
}

/** Consume call and spend budget before a tool executes. */
export async function consumeCallLimits(input: {
  readonly toolName: string;
  readonly args: Record<string, unknown>;
  readonly capability: string;
  readonly config: CerberusConfig;
  readonly session: DetectionSession;
}): Promise<LimitConsumeResult> {
  const spend = assessSpend(input.toolName, input.args, input.config, input.capability);
  if (spend.invalidReason !== undefined) {
    return {
      allowed: false,
      reason: spend.invalidReason,
      counters: emptyCounters(),
    };
  }
  const store = resolveLimitStore(input.config);
  return store.consume({
    scopeKey: limitScopeKey(input.config, input.session),
    limits: resolveRuntimeLimits(input.config),
    now: Date.now(),
    calls: 1,
    spend: spend.spend,
    financialTransactions: spend.financial ? 1 : 0,
    sessionId: input.session.sessionId,
  });
}

/** Consume sub-agent budget before a child is registered. */
export async function consumeSpawnLimits(input: {
  readonly config: CerberusConfig;
  readonly session: DetectionSession;
  readonly depth: number;
}): Promise<LimitConsumeResult> {
  const store = resolveLimitStore(input.config);
  return store.consume({
    scopeKey: limitScopeKey(input.config, input.session),
    limits: resolveRuntimeLimits(input.config),
    now: Date.now(),
    subAgents: 1,
    depth: input.depth,
  });
}

/** Depth of an agent below the root. Root is 0. */
export function agentDepth(session: DetectionSession, agentId: string): number {
  const graph = session.delegationGraph;
  if (graph === undefined) {
    return 0;
  }
  let depth = 0;
  let current = graph.nodes.get(agentId);
  const seen = new Set<string>();
  while (current?.parentAgentId !== undefined && !seen.has(current.agentId)) {
    seen.add(current.agentId);
    depth += 1;
    current = graph.nodes.get(current.parentAgentId);
  }
  return depth;
}
