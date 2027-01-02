/**
 * Multi-Agent Guard API — Developer-facing entry point for multi-agent systems.
 *
 * Extends the standard guard() API with delegation graph tracking,
 * sub-agent spawning, and per-agent risk state inspection.
 */

import type { CerberusConfig } from '../types/config.js';
import type { ToolExecutorFn } from '../engine/interceptor.js';
import type { MemoryGuardOptions } from './wrap.js';
import type { DelegationGraph, AgentType, RiskState } from '../graph/delegation.js';
import {
  createDelegationGraph,
  addAgent,
  verifyGraphIntegrity,
  isAuthorizedAgent,
} from '../graph/delegation.js';
import { guard } from './wrap.js';
import type { GuardResult } from './wrap.js';
import { computeCoverageCommitment } from '../engine/coverage.js';
import { deriveEnforcementPosture } from '../graph/enforcement-posture.js';
import { agentDepth, consumeSpawnLimits } from '../policy/limits.js';
import { scanForInjection } from '../classifiers/injection-scanner.js';
import { fuseInjectionDetectors, hasDetectors } from '../detectors/fusion.js';
import { recordUntrustedDestinations } from '../policy/destination.js';

/** Result of spawning a sub-agent. */
export interface SpawnAgentResult {
  /** Whether the agent was successfully registered. */
  readonly success: boolean;
  /** Error message if spawn failed. */
  readonly error?: string;
}

/** Extended guard result for multi-agent systems. */
export interface MultiAgentGuardResult extends GuardResult {
  /**
   * Register a sub-agent in the delegation graph.
   * @param agentId - Unique identifier for the sub-agent
   * @param agentType - Type of agent (subagent or tool_agent)
   * @param tools - Tools the sub-agent is authorized to use
   * @param context - Context string passed at handoff (hashed for integrity)
   * @param parentAgentId - ID of the parent agent (defaults to root)
   */
  readonly spawnAgent: (
    agentId: string,
    agentType: AgentType,
    tools: readonly string[],
    context: string,
    parentAgentId?: string,
  ) => Promise<SpawnAgentResult>;

  /** Get the current delegation graph. */
  readonly getDelegationGraph: () => DelegationGraph;

  /** Get the risk state for a specific agent. */
  readonly getAgentRiskState: (agentId: string) => RiskState | undefined;

  /**
   * Set the active agent for subsequent tool calls.
   * Updates session.currentAgentId so the pipeline knows which agent is executing.
   */
  readonly setActiveAgent: (agentId: string) => boolean;
}

/**
 * Create a multi-agent guard with delegation graph tracking.
 *
 * @param executors - Map of tool name to executor function
 * @param config - Cerberus configuration (must have multiAgent: true)
 * @param outboundTools - Names of tools that send data externally
 * @param rootAgentId - Unique ID for the root/orchestrator agent
 * @param memoryOptions - Optional L4 memory contamination tracking
 * @returns MultiAgentGuardResult with delegation management methods
 *
 * @example
 * ```typescript
 * const guarded = guardMultiAgent(myToolExecutors, {
 *   alertMode: 'interrupt',
 *   multiAgent: true,
 *   agentType: 'orchestrator',
 * }, ['sendEmail'], 'orchestrator-1');
 *
 * guarded.spawnAgent('research-agent', 'subagent', ['search', 'browse'], 'research task');
 * guarded.setActiveAgent('research-agent');
 * ```
 */
export function guardMultiAgent(
  executors: Record<string, ToolExecutorFn>,
  config: CerberusConfig,
  outboundTools: readonly string[],
  rootAgentId: string,
  memoryOptions?: MemoryGuardOptions,
): MultiAgentGuardResult {
  // Force multiAgent: true in the config
  const multiAgentConfig: CerberusConfig = {
    ...config,
    multiAgent: true,
  };

  const baseResult = guard(executors, multiAgentConfig, outboundTools, memoryOptions);
  const { session } = baseResult;

  // Create the delegation graph with the root agent
  const agentType = config.agentType ?? 'orchestrator';
  const declaredTools = Object.keys(executors);

  // Bind the coverage report in force into the signed manifest, so the receipt
  // attests *what was protected* (the per-layer coverage posture), not just the
  // authorized capability surface.
  const coverageCommitment = computeCoverageCommitment(baseResult.coverage);

  // Bind the effective per-layer enforcement posture in force (Axis 3a), so the
  // receipt also attests *what enforcement authority was in force* — a tampered
  // posture fails integrity.
  const enforcementPosture = deriveEnforcementPosture(config);

  const delegationGraph = createDelegationGraph(
    session.sessionId,
    {
      agentId: rootAgentId,
      agentType,
      declaredTools,
      riskState: { l1: false, l2: false, l3: false },
    },
    config.manifestSigner,
    coverageCommitment,
    { enforcementPosture },
  );

  // Attach graph to session so the interceptor can access it
  session.delegationGraph = delegationGraph;
  session.currentAgentId = rootAgentId;

  const liveGraph = (): DelegationGraph => session.delegationGraph ?? delegationGraph;

  const spawnAgent = async (
    agentId: string,
    spawnAgentType: AgentType,
    tools: readonly string[],
    context: string,
    parentAgentId?: string,
  ): Promise<SpawnAgentResult> => {
    const graph = liveGraph();
    const parentId = parentAgentId ?? rootAgentId;

    // Verify graph integrity before mutation, honouring the same verifier
    // override the per-turn gate uses (the public-key-only / KMS path).
    if (!verifyGraphIntegrity(graph, config.manifestVerifier)) {
      return { success: false, error: 'Graph integrity check failed' };
    }

    // Check for duplicate agent ID
    if (isAuthorizedAgent(graph, agentId)) {
      return { success: false, error: `Agent '${agentId}' already exists in the graph` };
    }

    const parentNode = graph.nodes.get(parentId);
    const parentTools = parentNode?.declaredTools ?? [];
    const reducedTools = tools.filter((tool) => parentTools.includes(tool));
    if (reducedTools.length !== tools.length) {
      return {
        success: false,
        error:
          'Delegation can only reduce permissions: child tools must be a subset of the parent.',
      };
    }

    const limited = await consumeSpawnLimits({
      config,
      session,
      depth: agentDepth(session, parentId) + 1,
    });
    if (!limited.allowed) {
      return { success: false, error: limited.reason ?? 'Sub-agent limit exceeded.' };
    }

    const added = addAgent(
      graph,
      {
        agentId,
        agentType: spawnAgentType,
        declaredTools: reducedTools,
        riskState: { l1: false, l2: false, l3: false },
      },
      parentId,
      context,
    );

    if (!added) {
      return { success: false, error: `Parent agent '${parentId}' not found in graph` };
    }

    // Handoff context is untrusted inter-agent input. Record injection and
    // destinations so a later outbound call can be decided against them.
    const regex = scanForInjection(context);
    const injected = hasDetectors(config)
      ? await fuseInjectionDetectors(context, regex, {
          detectors: config.detectors ?? [],
          ...(config.detectorThreshold !== undefined
            ? { detectorThreshold: config.detectorThreshold }
            : {}),
          ...(config.detectorTimeoutMs !== undefined
            ? { detectorTimeoutMs: config.detectorTimeoutMs }
            : {}),
        })
      : regex;
    if (hasDetectors(config) && 'detectors' in injected) {
      session.lastDetectorFusion = injected;
    }
    if (injected.patternsFound.length > 0) {
      for (const pattern of injected.patternsFound) {
        session.injectionPatternsFound.add(pattern);
      }
      session.untrustedSources.add(`handoff:${agentId}`);
      recordUntrustedDestinations(session.untrustedDestinations, context);
    }

    return { success: true };
  };

  const getDelegationGraph = (): DelegationGraph => liveGraph();

  const getAgentRiskState = (agentId: string): RiskState | undefined => {
    const node = liveGraph().nodes.get(agentId);
    if (!node) {
      return undefined;
    }
    return node.riskState;
  };

  const setActiveAgent = (agentId: string): boolean => {
    if (!isAuthorizedAgent(liveGraph(), agentId)) {
      return false;
    }
    session.currentAgentId = agentId;
    return true;
  };

  return {
    ...baseResult,
    spawnAgent,
    getDelegationGraph,
    getAgentRiskState,
    setActiveAgent,
  };
}
