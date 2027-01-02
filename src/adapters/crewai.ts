/**
 * CrewAI adapter — guardCrewAI() and guardCrewAICrew().
 *
 * Structural interfaces keep the open package free of a CrewAI dependency.
 * Call {@link loadCrewAIPeer} to lazily import an optional JS CrewAI peer.
 */

import type { CerberusConfig } from '../types/config.js';
import type { RiskAssessment } from '../types/signals.js';
import type { DetectionSession } from '../engine/session.js';
import type { ContaminationGraph } from '../graph/contamination.js';
import type { ProvenanceLedger } from '../graph/ledger.js';
import type { CoverageReport } from '../engine/coverage.js';
import { guard } from '../middleware/wrap.js';
import type { MemoryGuardOptions } from '../middleware/wrap.js';
import { withFrameworkToolDefinitions } from '../policy/framework-definitions.js';
import { sanitizeHandoff } from '../middleware/handoff.js';
import type { HandoffResult } from '../middleware/handoff.js';
import type { InspectOutputResult } from '../policy/inspect-output.js';
import { AsyncLocalStorage } from 'node:async_hooks';
import type { RawToolExecutorFn, ToolExecutorResult } from '../engine/interceptor.js';
import { shouldInterruptOutcome, throwIfCallBlocked } from './block.js';
import { loadCrewAIPeer } from './optional-peer.js';
import { serializeToolResult } from './serialize.js';

export { loadCrewAIPeer };

export type CrewAIToolFn = (input: Record<string, unknown>) => Promise<unknown>;

export interface CrewAIToolObject {
  readonly name: string;
  readonly execute?: CrewAIToolFn;
  readonly invoke?: (input: Record<string, unknown>) => Promise<unknown>;
  readonly schema?: unknown;
  readonly parameters?: unknown;
  readonly description?: string;
}

export type CrewAITool = CrewAIToolFn | CrewAIToolObject;

export interface CrewAIGuardConfig {
  readonly agentName: string;
  readonly role: string;
  readonly cerberus?: CerberusConfig;
  readonly trustOverrides?: CerberusConfig['trustOverrides'];
  readonly outboundTools?: readonly string[];
  readonly memoryOptions?: MemoryGuardOptions;
}

export interface CrewAIGuardResult {
  readonly tools: Readonly<Record<string, CrewAIToolFn>>;
  readonly agentName: string;
  readonly role: string;
  readonly session: DetectionSession;
  readonly assessments: readonly RiskAssessment[];
  readonly reset: (carriedReads?: Iterable<string>) => void;
  readonly destroy: () => void;
  readonly coverage: CoverageReport;
  readonly graph?: ContaminationGraph;
  readonly ledger?: ProvenanceLedger;
  readonly inspectOutput: (text: string) => InspectOutputResult;
}

export interface CrewAIAgentSpec {
  readonly agentName: string;
  readonly role: string;
  readonly tools: Readonly<Record<string, CrewAITool>>;
}

export interface CrewAICrewGuardConfig {
  readonly cerberus: CerberusConfig;
  readonly outboundTools?: readonly string[];
  readonly memoryOptions?: MemoryGuardOptions;
  /** When true (default), {@link CrewAICrewGuardResult.handoff} sanitizes state. */
  readonly sanitizeHandoffs?: boolean;
}

export interface CrewAICrewGuardResult {
  readonly agents: Readonly<Record<string, CrewAIGuardResult>>;
  readonly session: DetectionSession;
  readonly assessments: readonly RiskAssessment[];
  readonly reset: (carriedReads?: Iterable<string>) => void;
  readonly destroy: () => void;
  readonly coverage: CoverageReport;
  readonly inspectOutput: (text: string) => InspectOutputResult;
  readonly handoff: (state: unknown) => HandoffResult<unknown>;
}

function isToolObject(tool: CrewAITool): tool is CrewAIToolObject {
  return typeof tool === 'object' && tool !== null;
}

function resolveExecutor(tool: CrewAITool): CrewAIToolFn {
  if (typeof tool === 'function') {
    return tool;
  }
  if (typeof tool.execute === 'function') {
    return tool.execute.bind(tool);
  }
  if (typeof tool.invoke === 'function') {
    return (input) => tool.invoke!(input);
  }
  throw new Error('[Cerberus] CrewAI tool is missing execute() or invoke().');
}

function isGuardStream(value: unknown): value is ToolExecutorResult {
  return (
    typeof value === 'object' &&
    value !== null &&
    (Symbol.asyncIterator in value || 'getReader' in value)
  );
}

async function asGuardResult(value: unknown): Promise<ToolExecutorResult> {
  if (typeof value === 'string' || isGuardStream(value)) {
    return value;
  }
  return serializeToolResult(value);
}

function mergeCerberus(config: CrewAIGuardConfig): CerberusConfig {
  return {
    ...(config.cerberus ?? { alertMode: 'interrupt' }),
    ...(config.trustOverrides ? { trustOverrides: config.trustOverrides } : {}),
  };
}

interface LiveToolCall {
  raw?: ToolExecutorResult;
}

function wrapTools(
  tools: Readonly<Record<string, CrewAITool>>,
  guarded: ReturnType<typeof guard>,
  agentName: string,
  outboundTools: readonly string[],
  live: AsyncLocalStorage<LiveToolCall>,
): Record<string, CrewAIToolFn> {
  const wrappedTools: Record<string, CrewAIToolFn> = {};
  for (const name of Object.keys(tools)) {
    wrappedTools[name] = async (input): Promise<unknown> =>
      live.run({}, () =>
        guarded.runCall(async () => {
          const executor = guarded.executors[name];
          if (executor === undefined) {
            throw new Error(`[Cerberus] missing CrewAI executor for ${name}`);
          }
          const result = await executor(input);
          const outcome = guarded.getCallOutcome();
          const outbound = outboundTools.includes(name);
          throwIfCallBlocked(
            outcome,
            outbound,
            name,
            `blocked CrewAI tool ${name} for agent ${agentName}`,
            guarded.assessments,
          );
          if (!shouldInterruptOutcome(outcome, outbound) && outcome?.blocked === true) {
            const raw = live.getStore()?.raw;
            return typeof raw === 'string' ? raw : result;
          }
          return result;
        }),
      );
  }
  return wrappedTools;
}

function definitionSources(
  tools: Readonly<Record<string, CrewAITool>>,
): { name: string; schema?: unknown; parameters?: unknown; description?: string }[] {
  const out: { name: string; schema?: unknown; parameters?: unknown; description?: string }[] = [];
  for (const [name, tool] of Object.entries(tools)) {
    if (!isToolObject(tool)) {
      continue;
    }
    out.push({
      name,
      ...(tool.schema !== undefined ? { schema: tool.schema } : {}),
      ...(tool.parameters !== undefined ? { parameters: tool.parameters } : {}),
      ...(tool.description !== undefined ? { description: tool.description } : {}),
    });
  }
  return out;
}

/** Wrap a CrewAI agent's tool map at the real guard() tool boundary. */
export function guardCrewAI(
  tools: Readonly<Record<string, CrewAITool>>,
  config: CrewAIGuardConfig,
): CrewAIGuardResult {
  const cerberus = withFrameworkToolDefinitions(
    mergeCerberus(config),
    definitionSources(tools),
    config.outboundTools ?? [],
  );
  const live = new AsyncLocalStorage<LiveToolCall>();
  const executors: Record<string, RawToolExecutorFn> = {};
  for (const [name, tool] of Object.entries(tools)) {
    const executor = resolveExecutor(tool);
    executors[name] = async (input): Promise<ToolExecutorResult> => {
      const raw = await asGuardResult(await executor(input));
      const store = live.getStore();
      if (store !== undefined) {
        store.raw = raw;
      }
      return raw;
    };
  }
  const outboundTools = config.outboundTools ?? [];
  const guarded = guard(executors, cerberus, outboundTools, config.memoryOptions);
  return {
    tools: wrapTools(tools, guarded, config.agentName, outboundTools, live),
    agentName: config.agentName,
    role: config.role,
    session: guarded.session,
    assessments: guarded.assessments,
    reset: guarded.reset,
    destroy: guarded.destroy,
    coverage: guarded.coverage,
    inspectOutput: guarded.inspectOutput,
    ...(guarded.graph ? { graph: guarded.graph } : {}),
    ...(guarded.ledger ? { ledger: guarded.ledger } : {}),
  };
}

/**
 * Guard every agent in a crew on one shared session so a trifecta assembled
 * across agents is blocked before the outbound tool runs.
 */
export function guardCrewAICrew(
  agents: readonly CrewAIAgentSpec[],
  config: CrewAICrewGuardConfig,
): CrewAICrewGuardResult {
  const namespaced: Record<string, CrewAITool> = {};
  const sources: { name: string; schema?: unknown; parameters?: unknown; description?: string }[] =
    [];
  for (const agent of agents) {
    for (const [toolName, tool] of Object.entries(agent.tools)) {
      const key = `${agent.agentName}::${toolName}`;
      namespaced[key] = tool;
      if (isToolObject(tool)) {
        sources.push({
          name: key,
          ...(tool.schema !== undefined ? { schema: tool.schema } : {}),
          ...(tool.parameters !== undefined ? { parameters: tool.parameters } : {}),
          ...(tool.description !== undefined ? { description: tool.description } : {}),
        });
      }
    }
  }

  const outboundTools = (config.outboundTools ?? []).flatMap((name) => {
    if (name.includes('::')) {
      return [name];
    }
    return agents
      .filter((agent) => agent.tools[name] !== undefined)
      .map((agent) => `${agent.agentName}::${name}`);
  });

  const remappedOverrides = config.cerberus.trustOverrides?.flatMap((override) => {
    if (override.toolName.includes('::')) {
      return [override];
    }
    return agents
      .filter((agent) => agent.tools[override.toolName] !== undefined)
      .map((agent) => ({ ...override, toolName: `${agent.agentName}::${override.toolName}` }));
  });

  const remapCrew = <T extends { readonly toolName: string }>(
    entries: readonly T[] | undefined,
  ): T[] | undefined =>
    entries?.flatMap((entry) => {
      if (entry.toolName.includes('::')) {
        return [entry];
      }
      return agents
        .filter((agent) => agent.tools[entry.toolName] !== undefined)
        .map((agent) => ({ ...entry, toolName: `${agent.agentName}::${entry.toolName}` }));
    });

  const remappedSchemas = remapCrew(config.cerberus.policy?.toolSchemas);
  const remappedDefinitions = remapCrew(config.cerberus.policy?.toolDefinitions);
  const remappedContracts = remapCrew(config.cerberus.policy?.toolContracts);
  const remappedClasses =
    config.cerberus.policy?.toolClasses === undefined
      ? undefined
      : Object.fromEntries(
          Object.entries(config.cerberus.policy.toolClasses).flatMap(([name, capability]) => {
            if (name.includes('::')) {
              return [[name, capability] as const];
            }
            return agents
              .filter((agent) => agent.tools[name] !== undefined)
              .map((agent) => [`${agent.agentName}::${name}`, capability] as const);
          }),
        );

  const cerberus: CerberusConfig = withFrameworkToolDefinitions(
    {
      ...config.cerberus,
      ...(remappedOverrides !== undefined ? { trustOverrides: remappedOverrides } : {}),
      ...(config.cerberus.policy !== undefined ||
      remappedSchemas !== undefined ||
      remappedClasses !== undefined ||
      remappedDefinitions !== undefined ||
      remappedContracts !== undefined
        ? {
            policy: {
              ...config.cerberus.policy,
              ...(remappedSchemas !== undefined ? { toolSchemas: remappedSchemas } : {}),
              ...(remappedClasses !== undefined ? { toolClasses: remappedClasses } : {}),
              ...(remappedDefinitions !== undefined
                ? { toolDefinitions: remappedDefinitions }
                : {}),
              ...(remappedContracts !== undefined ? { toolContracts: remappedContracts } : {}),
            },
          }
        : {}),
    },
    sources,
    outboundTools,
  );

  const live = new AsyncLocalStorage<LiveToolCall>();
  const executors: Record<string, RawToolExecutorFn> = {};
  for (const [name, tool] of Object.entries(namespaced)) {
    const executor = resolveExecutor(tool);
    executors[name] = async (input): Promise<ToolExecutorResult> => {
      const raw = await asGuardResult(await executor(input));
      const store = live.getStore();
      if (store !== undefined) {
        store.raw = raw;
      }
      return raw;
    };
  }

  const guarded = guard(executors, cerberus, outboundTools, config.memoryOptions);
  const wrappedAgents: Record<string, CrewAIGuardResult> = {};
  for (const agent of agents) {
    const agentTools: Record<string, CrewAIToolFn> = {};
    for (const toolName of Object.keys(agent.tools)) {
      const key = `${agent.agentName}::${toolName}`;
      agentTools[toolName] = async (input): Promise<unknown> =>
        live.run({}, () =>
          guarded.runCall(async () => {
            const executor = guarded.executors[key];
            if (executor === undefined) {
              throw new Error(`[Cerberus] missing CrewAI executor for ${key}`);
            }
            const result = await executor(input);
            const outcome = guarded.getCallOutcome();
            const outbound = outboundTools.includes(key);
            throwIfCallBlocked(
              outcome,
              outbound,
              key,
              `blocked CrewAI tool ${toolName} for agent ${agent.agentName}`,
              guarded.assessments,
            );
            if (!shouldInterruptOutcome(outcome, outbound) && outcome?.blocked === true) {
              const raw = live.getStore()?.raw;
              return typeof raw === 'string' ? raw : result;
            }
            return result;
          }),
        );
    }
    wrappedAgents[agent.agentName] = {
      tools: agentTools,
      agentName: agent.agentName,
      role: agent.role,
      session: guarded.session,
      assessments: guarded.assessments,
      reset: guarded.reset,
      destroy: guarded.destroy,
      coverage: guarded.coverage,
      inspectOutput: guarded.inspectOutput,
      ...(guarded.graph ? { graph: guarded.graph } : {}),
      ...(guarded.ledger ? { ledger: guarded.ledger } : {}),
    };
  }

  const sanitize = config.sanitizeHandoffs !== false;
  return {
    agents: wrappedAgents,
    session: guarded.session,
    assessments: guarded.assessments,
    reset: guarded.reset,
    destroy: guarded.destroy,
    coverage: guarded.coverage,
    inspectOutput: guarded.inspectOutput,
    handoff: (state) => (sanitize ? sanitizeHandoff(state) : { state, findings: [] }),
  };
}
