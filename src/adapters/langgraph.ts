/**
 * LangGraph.js adapter — guardLangGraph().
 *
 * Duck-typed: applications do not need @langchain/langgraph installed.
 * Call {@link loadLangGraphPeer} when you want the optional peer loaded.
 *
 * Each node is wrapped as a guarded tool named `langgraph_node::<name>`.
 * Runtime state stays on the call; the policy boundary sees a serialized
 * `state` string plus any destination fields copied from that state.
 * Nodes share one detection session, so a trifecta assembled across nodes
 * is blocked before the outbound node writes state.
 */

import { AsyncLocalStorage } from 'node:async_hooks';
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
import { isBlockedToolResult, throwIfBlocked } from './block.js';
import { loadLangGraphPeer } from './optional-peer.js';

export { loadLangGraphPeer };

export interface LangGraphState {
  readonly [key: string]: unknown;
}

export interface LangGraphNode {
  readonly name: string;
  invoke(state: LangGraphState): Promise<LangGraphState>;
}

export interface LangGraphGuardConfig {
  readonly cerberus: CerberusConfig;
  readonly outboundTools?: readonly string[];
  readonly memoryOptions?: MemoryGuardOptions;
  /**
   * When true (default), {@link LangGraphGuardResult.handoff} runs
   * {@link sanitizeHandoff} on state passed between nodes.
   */
  readonly sanitizeHandoffs?: boolean;
}

export interface LangGraphGuardResult {
  readonly nodes: Readonly<Record<string, LangGraphNode>>;
  readonly session: DetectionSession;
  readonly assessments: readonly RiskAssessment[];
  readonly reset: (carriedReads?: Iterable<string>) => void;
  readonly destroy: () => void;
  readonly coverage: CoverageReport;
  readonly graph?: ContaminationGraph;
  readonly ledger?: ProvenanceLedger;
  readonly inspectOutput: (text: string) => InspectOutputResult;
  /** Sanitize state handed from one node (or agent) to the next. */
  readonly handoff: (state: LangGraphState) => HandoffResult<LangGraphState>;
}

const DESTINATION_KEYS = ['to', 'recipient', 'email', 'destination', 'url'] as const;

const STATE_PARAMETERS = {
  type: 'object',
  properties: {
    state: { type: 'string' },
    to: { type: 'string' },
    recipient: { type: 'string' },
    email: { type: 'string' },
    destination: { type: 'string' },
    url: { type: 'string' },
  },
} as const;

interface LiveNodeCall {
  input: LangGraphState;
  output?: LangGraphState;
}

export function langGraphToolName(nodeName: string): string {
  return `langgraph_node::${nodeName}`;
}

function encodeState(state: LangGraphState): string {
  return JSON.stringify(state);
}

function policyArgs(state: LangGraphState): Record<string, unknown> {
  const args: Record<string, unknown> = { state: encodeState(state) };
  for (const key of DESTINATION_KEYS) {
    const value = state[key];
    if (typeof value === 'string' && value.length > 0) {
      args[key] = value;
    }
  }
  return args;
}

function isNodeArray(
  nodes: readonly LangGraphNode[] | Readonly<Record<string, LangGraphNode>>,
): nodes is readonly LangGraphNode[] {
  return Array.isArray(nodes);
}

function nodeEntries(
  nodes: readonly LangGraphNode[] | Readonly<Record<string, LangGraphNode>>,
): readonly (readonly [string, LangGraphNode])[] {
  if (isNodeArray(nodes)) {
    return nodes.map((node) => [node.name, node] as const);
  }
  return Object.entries(nodes);
}

function remapNamed<T extends { readonly toolName: string }>(
  entries: readonly T[] | undefined,
  qualify: (name: string) => string,
): T[] | undefined {
  return entries?.map((entry) => ({ ...entry, toolName: qualify(entry.toolName) }));
}

/**
 * Intercept every node transition before the node can write to graph state.
 */
export function guardLangGraph(
  nodes: readonly LangGraphNode[] | Readonly<Record<string, LangGraphNode>>,
  config: LangGraphGuardConfig,
): LangGraphGuardResult {
  const entries = nodeEntries(nodes);
  const nodeNames = new Set(entries.map(([name]) => name));
  const qualify = (name: string): string =>
    name.startsWith('langgraph_node::') || !nodeNames.has(name) ? name : langGraphToolName(name);
  const outboundTools = (config.outboundTools ?? []).map(qualify);
  const remappedOverrides = remapNamed(config.cerberus.trustOverrides, qualify);
  const remappedSchemas = remapNamed(config.cerberus.policy?.toolSchemas, qualify);
  const remappedDefinitions = remapNamed(config.cerberus.policy?.toolDefinitions, qualify);
  const remappedContracts = remapNamed(config.cerberus.policy?.toolContracts, qualify);
  const remappedClasses =
    config.cerberus.policy?.toolClasses === undefined
      ? undefined
      : Object.fromEntries(
          Object.entries(config.cerberus.policy.toolClasses).map(([name, capability]) => [
            qualify(name),
            capability,
          ]),
        );
  const definitionSources = entries.map(([name]) => ({
    name: langGraphToolName(name),
    parameters: STATE_PARAMETERS,
  }));
  const cerberus = withFrameworkToolDefinitions(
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
    definitionSources,
    outboundTools,
  );

  const live = new AsyncLocalStorage<LiveNodeCall>();
  const executors: Record<string, (args: Record<string, unknown>) => Promise<string>> = {};
  for (const [name, node] of entries) {
    const toolName = langGraphToolName(name);
    executors[toolName] = async (): Promise<string> => {
      const store = live.getStore();
      const state = store?.input ?? {};
      const next = await node.invoke(state);
      if (store !== undefined) {
        store.output = next;
      }
      return encodeState(next);
    };
  }

  const guarded = guard(executors, cerberus, outboundTools, config.memoryOptions);
  const wrappedNodes: Record<string, LangGraphNode> = {};
  for (const [name] of entries) {
    const toolName = langGraphToolName(name);
    wrappedNodes[name] = {
      name,
      invoke: async (state): Promise<LangGraphState> =>
        live.run({ input: state }, async () => {
          const executor = guarded.executors[toolName];
          if (executor === undefined) {
            throw new Error(`[Cerberus] missing LangGraph executor for ${toolName}`);
          }
          const result = await executor(policyArgs(state));
          if (isBlockedToolResult(result)) {
            const outbound = outboundTools.includes(toolName);
            const before = result.includes('before execution');
            if (before || outbound) {
              throwIfBlocked(
                result,
                toolName,
                `blocked LangGraph node transition ${name}`,
                guarded.getLastOutcome(),
                guarded.assessments,
              );
            }
            return live.getStore()?.output ?? state;
          }
          return live.getStore()?.output ?? state;
        }),
    };
  }

  const sanitize = config.sanitizeHandoffs !== false;
  return {
    nodes: wrappedNodes,
    session: guarded.session,
    assessments: guarded.assessments,
    reset: guarded.reset,
    destroy: guarded.destroy,
    coverage: guarded.coverage,
    inspectOutput: guarded.inspectOutput,
    handoff: (state) => (sanitize ? sanitizeHandoff(state) : { state, findings: [] }),
    ...(guarded.graph ? { graph: guarded.graph } : {}),
    ...(guarded.ledger ? { ledger: guarded.ledger } : {}),
  };
}
