// ── LangChain ────────────────────────────────────────────────────────
export { guardLangChain } from './langchain.js';
export type { LangChainTool, LangChainGuardConfig, LangChainGuardResult } from './langchain.js';

// ── Vercel AI SDK ────────────────────────────────────────────────────
export { guardVercelAI } from './vercel-ai.js';
export type {
  VercelAITool,
  VercelAIToolMap,
  VercelAIGuardConfig,
  VercelAIGuardResult,
} from './vercel-ai.js';

// ── OpenAI Agents SDK ────────────────────────────────────────────────
export { createCerberusGuardrail } from './openai-agents.js';
export type {
  GuardrailFunctionOutput,
  OpenAIAgentsGuardConfig,
  OpenAIAgentsGuardrailResult,
} from './openai-agents.js';

// ── AutoGen (placeholder) ────────────────────────────────────────────
export type { AutoGenAdapterConfig } from './autogen.js';

// ── LangGraph.js ───────────────────────────────────────────────────
export { guardLangGraph, langGraphToolName, loadLangGraphPeer } from './langgraph.js';
export type {
  LangGraphState,
  LangGraphNode,
  LangGraphGuardConfig,
  LangGraphGuardResult,
} from './langgraph.js';

// ── CrewAI ─────────────────────────────────────────────────────────
export { guardCrewAI, guardCrewAICrew, loadCrewAIPeer } from './crewai.js';
export type {
  CrewAITool,
  CrewAIToolFn,
  CrewAIToolObject,
  CrewAIGuardConfig,
  CrewAIGuardResult,
  CrewAIAgentSpec,
  CrewAICrewGuardConfig,
  CrewAICrewGuardResult,
} from './crewai.js';
export { CerberusInterruptError } from './errors.js';
export { OptionalPeerMissingError } from './optional-peer.js';

// ── Live framework memory adapter (feeds the TTP ledger) ─────────────
export {
  createMemoryProvenanceTracker,
  guardMemoryStore,
  guardLangGraphStore,
  defaultStoreContent,
  langGraphNodeId,
} from './memory-store.js';
export type {
  MemoryProvenanceTracker,
  MemoryProvenanceTrackerOptions,
  MemoryWriteOptions,
  MemoryReadOptions,
  GuardableKVStore,
  StoreMapping,
  GuardableLangGraphStore,
  LangGraphStoreItem,
} from './memory-store.js';
