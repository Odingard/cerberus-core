/**
 * Inventory shapes for static agent / MCP discovery.
 * Field names stay stable so CI gates can consume the JSON report.
 */

export type DiscoveryFramework =
  | 'openai'
  | 'anthropic'
  | 'langchain'
  | 'langgraph'
  | 'crewai'
  | 'autogen'
  | 'llamaindex'
  | 'vercel-ai'
  | 'openai-agents'
  | 'mcp-client'
  | 'cerberus'
  | 'unknown';

export type ToolRiskKind = 'read-private' | 'read-untrusted' | 'outbound';

export interface DiscoveryCallSite {
  readonly file: string;
  readonly line: number;
  readonly framework: DiscoveryFramework;
  readonly symbol: string;
  readonly wrappedByCerberus: boolean;
}

export interface DiscoveryTool {
  readonly file: string;
  readonly line: number;
  readonly name: string;
  readonly guarded: boolean;
  readonly inferredRisk: ToolRiskKind | 'unclassified';
}

export interface DiscoveryMcpServer {
  readonly name: string;
  readonly configPath: string;
  readonly command: string | null;
  readonly args: readonly string[];
  readonly toolCount: number | null;
}

export interface DiscoveryRiskFlag {
  readonly kind: ToolRiskKind | 'unguarded-mcp-server';
  readonly name: string;
  readonly file: string;
  readonly reason: string;
}

export interface DiscoveryCoverage {
  readonly totalCallSites: number;
  readonly wrapped: number;
  readonly unwrapped: number;
  readonly coveragePct: number;
  readonly totalTools: number;
  readonly guardedTools: number;
  readonly unguardedTools: number;
}

export interface DiscoveryReport {
  readonly scanId: string;
  readonly generatedAt: string;
  readonly root: string;
  readonly callSites: readonly DiscoveryCallSite[];
  readonly tools: readonly DiscoveryTool[];
  readonly mcpServers: readonly DiscoveryMcpServer[];
  readonly riskFlags: readonly DiscoveryRiskFlag[];
  readonly coverage: DiscoveryCoverage;
  readonly errors: readonly string[];
  readonly missingTypeScriptIntegrations: readonly string[];
}

export const PYTHON_SDK_INTEGRATIONS = [
  'LangChain',
  'LangGraph',
  'CrewAI',
  'AutoGen',
  'LlamaIndex',
  'OpenAI',
] as const;

/** Python SDK integrations that still have no TypeScript adapter in this package. */
export const MISSING_TYPESCRIPT_INTEGRATIONS = ['AutoGen', 'LlamaIndex'] as const;
