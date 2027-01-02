/**
 * Read-only static scanner for AI-agent and MCP usage.
 *
 * Walks a project tree, reads source and config files, and never executes
 * project code or opens a network connection.
 */

import { lstatSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { classifyTool } from '../middleware/auto-classify.js';
import { readContainedFile } from './read-contained.js';
import { redactMcpArgs, redactMcpCommand, redactMcpServerName } from './redact.js';
import type {
  DiscoveryCallSite,
  DiscoveryFramework,
  DiscoveryMcpServer,
  DiscoveryReport,
  DiscoveryRiskFlag,
  DiscoveryTool,
  ToolRiskKind,
} from './schema.js';
import { MISSING_TYPESCRIPT_INTEGRATIONS } from './schema.js';

const SKIP_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  '.tox',
  '.venv',
  'venv',
  'env',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.cache',
  '.next',
  '.turbo',
]);

const SOURCE_EXT = /\.(?:[cm]?[jt]s|tsx|jsx)$/;

const MCP_CONFIG_LOCATIONS = [
  '.mcp.json',
  'mcp.json',
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  '.vscode/settings.json',
  'claude_desktop_config.json',
  '.config/Claude/claude_desktop_config.json',
  '.config/claude-desktop/config.json',
  'Library/Application Support/Claude/claude_desktop_config.json',
  'AppData/Roaming/Claude/claude_desktop_config.json',
] as const;

const HOME_MCP_LOCATIONS = [
  '.cursor/mcp.json',
  '.vscode/mcp.json',
  'claude_desktop_config.json',
  '.config/Claude/claude_desktop_config.json',
  '.config/claude-desktop/config.json',
  'Library/Application Support/Claude/claude_desktop_config.json',
  'AppData/Roaming/Claude/claude_desktop_config.json',
] as const;

const IMPORT_PATTERNS: readonly { readonly re: RegExp; readonly framework: DiscoveryFramework }[] =
  [
    { re: /(?:from|require\()\s*['"]openai['"]/, framework: 'openai' },
    { re: /(?:from|require\()\s*['"]@anthropic-ai\/sdk['"]/, framework: 'anthropic' },
    {
      re: /(?:from|require\()\s*['"]@langchain\/langgraph(?:\/[^'"]*)?['"]/,
      framework: 'langgraph',
    },
    { re: /(?:from|require\()\s*['"]@langchain\/(?!langgraph)/, framework: 'langchain' },
    { re: /(?:from|require\()\s*['"]langchain['"]/, framework: 'langchain' },
    {
      re: /(?:from|require\()\s*['"](?:crewai|crewai-ts|@crewai-ts\/[^'"]+)['"]/,
      framework: 'crewai',
    },
    { re: /(?:from|require\()\s*['"](?:@?autogen|pyautogen)['"]/, framework: 'autogen' },
    { re: /(?:from|require\()\s*['"]llamaindex['"]/, framework: 'llamaindex' },
    { re: /(?:from|require\()\s*['"]ai['"]/, framework: 'vercel-ai' },
    { re: /(?:from|require\()\s*['"]@ai-sdk\//, framework: 'vercel-ai' },
    { re: /(?:from|require\()\s*['"]@openai\/agents['"]/, framework: 'openai-agents' },
    { re: /(?:from|require\()\s*['"]@modelcontextprotocol\/sdk/, framework: 'mcp-client' },
    { re: /(?:from|require\()\s*['"]@cerberus-ai\/core['"]/, framework: 'cerberus' },
  ];

const CALL_PATTERNS: readonly {
  readonly re: RegExp;
  readonly framework: DiscoveryFramework;
  readonly symbol: string;
}[] = [
  { re: /\bnew\s+OpenAI\s*\(/, framework: 'openai', symbol: 'OpenAI' },
  { re: /\bnew\s+Anthropic\s*\(/, framework: 'anthropic', symbol: 'Anthropic' },
  { re: /\bnew\s+ChatOpenAI\s*\(/, framework: 'langchain', symbol: 'ChatOpenAI' },
  { re: /\bnew\s+ChatAnthropic\s*\(/, framework: 'langchain', symbol: 'ChatAnthropic' },
  { re: /\bnew\s+StateGraph\s*\(/, framework: 'langgraph', symbol: 'StateGraph' },
  { re: /\bnew\s+Agent\s*\(/, framework: 'crewai', symbol: 'Agent' },
  { re: /\bnew\s+Crew\s*\(/, framework: 'crewai', symbol: 'Crew' },
  { re: /\bgenerateText\s*\(/, framework: 'vercel-ai', symbol: 'generateText' },
  { re: /\bstreamText\s*\(/, framework: 'vercel-ai', symbol: 'streamText' },
  { re: /\bnew\s+Agent\s*\(/, framework: 'openai-agents', symbol: 'Agent' },
  { re: /\bguardLangChain\s*\(/, framework: 'cerberus', symbol: 'guardLangChain' },
  { re: /\bguardLangGraph\s*\(/, framework: 'cerberus', symbol: 'guardLangGraph' },
  { re: /\bguardCrewAI(?:Crew)?\s*\(/, framework: 'cerberus', symbol: 'guardCrewAI' },
  { re: /\bguardVercelAI\s*\(/, framework: 'cerberus', symbol: 'guardVercelAI' },
  {
    re: /\bcreateCerberusGuardrail\s*\(/,
    framework: 'cerberus',
    symbol: 'createCerberusGuardrail',
  },
  { re: /\bautoGuard\s*\(/, framework: 'cerberus', symbol: 'autoGuard' },
  { re: /\bguardMultiAgent\s*\(/, framework: 'cerberus', symbol: 'guardMultiAgent' },
  { re: /\bguard\s*\(/, framework: 'cerberus', symbol: 'guard' },
];

const GUARD_CALL =
  /\b(?:guard|autoGuard|guardLangChain|guardLangGraph|guardCrewAI(?:Crew)?|guardVercelAI|createCerberusGuardrail|guardMultiAgent)\s*\(/;

const TOOL_NAME_PATTERNS: readonly RegExp[] = [
  /\bname\s*:\s*['"]([A-Za-z_][\w.-]*)['"]/g,
  /\btool\s*\(\s*\{[^}]*\bname\s*:\s*['"]([A-Za-z_][\w.-]*)['"]/g,
  /\bDynamicStructuredTool\b[\s\S]{0,200}?\bname\s*:\s*['"]([A-Za-z_][\w.-]*)['"]/g,
];

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function lineOf(source: string, index: number): number {
  return source.slice(0, index).split('\n').length;
}

function importedFrameworks(source: string): Set<DiscoveryFramework> {
  const found = new Set<DiscoveryFramework>();
  for (const pattern of IMPORT_PATTERNS) {
    if (pattern.re.test(source)) {
      found.add(pattern.framework);
    }
  }
  return found;
}

function riskFromName(name: string): ToolRiskKind | 'unclassified' {
  const classified = classifyTool(name);
  if (classified.role === 'outbound') {
    return 'outbound';
  }
  if (classified.role === 'external-content') {
    return 'read-untrusted';
  }
  if (classified.role === 'data-source') {
    return 'read-private';
  }
  return 'unclassified';
}

function scanSourceFile(
  absPath: string,
  root: string,
): {
  readonly callSites: DiscoveryCallSite[];
  readonly tools: DiscoveryTool[];
  readonly errors: string[];
} {
  const errors: string[] = [];
  let source: string;
  try {
    source = readContainedFile(root, absPath);
  } catch (cause) {
    errors.push(`read ${absPath}: ${cause instanceof Error ? cause.message : String(cause)}`);
    return { callSites: [], tools: [], errors };
  }

  const rel = relative(root, absPath).split('\\').join('/');
  const stripped = stripComments(source);
  const imports = importedFrameworks(stripped);
  const wrapped = imports.has('cerberus') && GUARD_CALL.test(stripped);
  const callSites: DiscoveryCallSite[] = [];

  for (const pattern of CALL_PATTERNS) {
    if (pattern.symbol === 'Agent' && pattern.framework === 'crewai' && !imports.has('crewai')) {
      continue;
    }
    if (
      pattern.symbol === 'Agent' &&
      pattern.framework === 'openai-agents' &&
      !imports.has('openai-agents')
    ) {
      continue;
    }
    if (pattern.framework === 'vercel-ai' && !imports.has('vercel-ai')) {
      continue;
    }
    if (pattern.framework === 'cerberus' && !imports.has('cerberus')) {
      continue;
    }
    const re = new RegExp(
      pattern.re.source,
      pattern.re.flags.includes('g') ? pattern.re.flags : `${pattern.re.flags}g`,
    );
    let match: RegExpExecArray | null = re.exec(stripped);
    while (match !== null) {
      callSites.push({
        file: rel,
        line: lineOf(stripped, match.index),
        framework: pattern.framework,
        symbol: pattern.symbol,
        wrappedByCerberus: wrapped,
      });
      match = re.exec(stripped);
    }
  }

  for (const framework of imports) {
    if (framework === 'cerberus') {
      continue;
    }
    if (!callSites.some((site) => site.framework === framework)) {
      const importMatch = IMPORT_PATTERNS.find((pattern) => pattern.framework === framework);
      const index = importMatch === undefined ? 0 : stripped.search(importMatch.re);
      callSites.push({
        file: rel,
        line: lineOf(stripped, Math.max(0, index)),
        framework,
        symbol: 'import',
        wrappedByCerberus: wrapped,
      });
    }
  }

  const tools: DiscoveryTool[] = [];
  const seen = new Set<string>();
  const looksLikeToolFile =
    /\b(?:invoke|execute|DynamicStructuredTool|tool)\b/.test(stripped) ||
    /\b(?:tools|executors)\s*[:=]/.test(stripped) ||
    /\bguard\s*\(/.test(stripped);
  if (looksLikeToolFile) {
    for (const pattern of TOOL_NAME_PATTERNS) {
      const re = new RegExp(pattern.source, 'g');
      let match: RegExpExecArray | null = re.exec(stripped);
      while (match !== null) {
        const name = match[1];
        if (name !== undefined && !seen.has(name)) {
          seen.add(name);
          tools.push({
            file: rel,
            line: lineOf(stripped, match.index),
            name,
            guarded: wrapped,
            inferredRisk: riskFromName(name),
          });
        }
        match = re.exec(stripped);
      }
    }
    const mapPattern = /(?:const|let|var)\s+(?:executors|tools)\b[^=]*=\s*\{([\s\S]*?)\n\}/g;
    let mapMatch: RegExpExecArray | null = mapPattern.exec(stripped);
    while (mapMatch !== null) {
      const body = mapMatch[1] ?? '';
      const keyPattern = /(?:^|,)\s*([A-Za-z_][\w]*)\s*:/gm;
      let keyMatch: RegExpExecArray | null = keyPattern.exec(body);
      while (keyMatch !== null) {
        const name = keyMatch[1];
        if (name !== undefined && !seen.has(name)) {
          seen.add(name);
          tools.push({
            file: rel,
            line: lineOf(stripped, mapMatch.index + keyMatch.index),
            name,
            guarded: wrapped,
            inferredRisk: riskFromName(name),
          });
        }
        keyMatch = keyPattern.exec(body);
      }
      mapMatch = mapPattern.exec(stripped);
    }
  }

  return { callSites, tools, errors };
}

function walkSources(root: string, errors: string[]): string[] {
  const out: string[] = [];
  const visited = new Set<string>();

  const contained = (candidate: string, kind: string): boolean => {
    if (isInsideRoot(root, candidate)) {
      return true;
    }
    errors.push(`${kind} ${candidate}: resolved path is outside the scan root`);
    return false;
  };

  const visit = (dir: string): void => {
    if (!contained(dir, 'walk')) {
      return;
    }
    let realDir: string;
    try {
      realDir = realpathSync(dir);
    } catch {
      errors.push(`walk ${dir}: cannot resolve`);
      return;
    }
    if (visited.has(realDir)) {
      return;
    }
    visited.add(realDir);

    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry) || entry.startsWith('.')) {
        if (entry === '.cursor' || entry === '.vscode') {
          // config dirs are scanned separately
        } else if (entry.startsWith('.')) {
          continue;
        }
      }
      const full = join(dir, entry);
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink() && !contained(full, 'symlink')) {
        continue;
      }
      let stats;
      try {
        stats = lst.isSymbolicLink() ? statSync(full) : lst;
      } catch {
        errors.push(`walk ${full}: broken symlink`);
        continue;
      }
      if (stats.isDirectory()) {
        if (!SKIP_DIRS.has(entry) && !entry.startsWith('.')) {
          visit(full);
        }
      } else if (stats.isFile() && SOURCE_EXT.test(entry)) {
        if (contained(full, 'source')) {
          out.push(full);
        }
      }
    }
  };
  visit(root);
  return out;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return undefined;
  }
  return value as Record<string, unknown>;
}

function displayedCommand(
  rec: Record<string, unknown>,
  showArgs: boolean,
  projectRoot: string,
): string | null {
  const command = typeof rec['command'] === 'string' ? rec['command'] : null;
  const url = typeof rec['url'] === 'string' ? rec['url'] : null;
  const raw = command ?? url;
  if (showArgs) {
    return raw;
  }
  return redactMcpCommand(raw, projectRoot);
}

function mcpServerFromRecord(
  name: string,
  rec: Record<string, unknown>,
  configPath: string,
  showArgs: boolean,
  projectRoot: string,
): DiscoveryMcpServer {
  const rawArgs = Array.isArray(rec['args'])
    ? rec['args'].filter((item): item is string => typeof item === 'string')
    : [];
  return {
    name: showArgs ? name : redactMcpServerName(name),
    configPath,
    command: displayedCommand(rec, showArgs, projectRoot),
    args: showArgs ? rawArgs : redactMcpArgs(rawArgs, projectRoot),
    toolCount: Array.isArray(rec['tools']) ? rec['tools'].length : null,
  };
}

function parseMcpServers(
  raw: unknown,
  configPath: string,
  showArgs: boolean,
  projectRoot: string,
): DiscoveryMcpServer[] {
  const root = asRecord(raw);
  if (root === undefined) {
    return [];
  }
  const servers: DiscoveryMcpServer[] = [];
  const mcpServers = asRecord(root['mcpServers']) ?? asRecord(asRecord(root['mcp'])?.['servers']);
  if (mcpServers !== undefined) {
    for (const [name, entry] of Object.entries(mcpServers)) {
      const rec = asRecord(entry);
      if (rec === undefined) {
        continue;
      }
      servers.push(mcpServerFromRecord(name, rec, configPath, showArgs, projectRoot));
    }
  }
  if (Array.isArray(root['servers'])) {
    for (const entry of root['servers']) {
      const rec = asRecord(entry);
      if (rec === undefined) {
        continue;
      }
      const name = typeof rec['name'] === 'string' ? rec['name'] : 'unknown';
      servers.push(mcpServerFromRecord(name, rec, configPath, showArgs, projectRoot));
    }
  }
  return servers;
}

function readMcpFile(
  path: string,
  errors: string[],
  showArgs: boolean,
  root: string,
): DiscoveryMcpServer[] {
  try {
    const raw: unknown = JSON.parse(readContainedFile(root, path));
    return parseMcpServers(raw, path, showArgs, root);
  } catch (cause) {
    errors.push(`mcp ${path}: ${cause instanceof Error ? cause.message : String(cause)}`);
    return [];
  }
}

function isInsideRoot(root: string, candidate: string): boolean {
  try {
    const realRoot = realpathSync(root);
    const realCandidate = realpathSync(candidate);
    return realCandidate === realRoot || realCandidate.startsWith(realRoot + sep);
  } catch {
    return false;
  }
}

function findMcpConfigs(root: string, includeHome: boolean, errors: string[]): string[] {
  const found: string[] = [];
  for (const rel of MCP_CONFIG_LOCATIONS) {
    const path = join(root, rel);
    try {
      const lst = lstatSync(path);
      if (lst.isFile() || lst.isSymbolicLink()) {
        if (!isInsideRoot(root, path)) {
          errors.push(`mcp ${path}: resolved path is outside the scan root`);
          continue;
        }
        if (statSync(path).isFile()) {
          found.push(path);
        }
      }
    } catch {
      // absent
    }
  }
  if (includeHome) {
    const home = homedir();
    for (const rel of HOME_MCP_LOCATIONS) {
      const path = join(home, rel);
      try {
        if (statSync(path).isFile() && !found.includes(path)) {
          found.push(path);
        }
      } catch {
        // absent
      }
    }
  }
  return found;
}

function coverageOf(
  callSites: readonly DiscoveryCallSite[],
  tools: readonly DiscoveryTool[],
): DiscoveryReport['coverage'] {
  const wrapped = callSites.filter((site) => site.wrappedByCerberus).length;
  const guardedTools = tools.filter((tool) => tool.guarded).length;
  const total = callSites.length;
  return {
    totalCallSites: total,
    wrapped,
    unwrapped: total - wrapped,
    coveragePct: total === 0 ? 0 : Math.round((10000 * wrapped) / total) / 100,
    totalTools: tools.length,
    guardedTools,
    unguardedTools: tools.length - guardedTools,
  };
}

function riskFlagsOf(
  tools: readonly DiscoveryTool[],
  mcpServers: readonly DiscoveryMcpServer[],
  anyGuard: boolean,
): DiscoveryRiskFlag[] {
  const flags: DiscoveryRiskFlag[] = [];
  for (const tool of tools) {
    if (tool.guarded || tool.inferredRisk === 'unclassified') {
      continue;
    }
    flags.push({
      kind: tool.inferredRisk,
      name: tool.name,
      file: tool.file,
      reason: `Tool "${tool.name}" looks like ${tool.inferredRisk} and is not wrapped by a Cerberus guard in ${tool.file}.`,
    });
  }
  if (!anyGuard) {
    for (const server of mcpServers) {
      flags.push({
        kind: 'unguarded-mcp-server',
        name: server.name,
        file: server.configPath,
        reason: `MCP server "${server.name}" is registered in ${server.configPath} and no Cerberus guard call was found in the scanned sources.`,
      });
    }
  }
  return flags;
}

export interface DiscoverOptions {
  readonly includeMcpHome?: boolean;
  /**
   * When true, MCP args are copied verbatim. Unsafe: inventories can contain
   * tokens, passwords, and URL credentials. Default is redacted.
   */
  readonly showArgs?: boolean;
}

/** Statically scan `root` for agent frameworks, tools, MCP configs, and guard coverage. */
export function discoverProject(root: string, options: DiscoverOptions = {}): DiscoveryReport {
  const resolved = resolve(root);
  const errors: string[] = [];
  const callSites: DiscoveryCallSite[] = [];
  const tools: DiscoveryTool[] = [];

  try {
    if (!statSync(resolved).isDirectory()) {
      errors.push(`root is not a directory: ${resolved}`);
    }
  } catch {
    errors.push(`root does not exist: ${resolved}`);
    const generatedAt = new Date().toISOString();
    return {
      scanId: `disc-${generatedAt}`,
      generatedAt,
      root: resolved,
      callSites: [],
      tools: [],
      mcpServers: [],
      riskFlags: [],
      coverage: coverageOf([], []),
      errors,
      missingTypeScriptIntegrations: [...MISSING_TYPESCRIPT_INTEGRATIONS],
    };
  }

  for (const file of walkSources(resolved, errors)) {
    const scanned = scanSourceFile(file, resolved);
    callSites.push(...scanned.callSites);
    tools.push(...scanned.tools);
    errors.push(...scanned.errors);
  }

  const mcpServers: DiscoveryMcpServer[] = [];
  for (const cfg of findMcpConfigs(resolved, options.includeMcpHome === true, errors)) {
    mcpServers.push(...readMcpFile(cfg, errors, options.showArgs === true, resolved));
  }

  const generatedAt = new Date().toISOString();
  const anyGuard = callSites.some(
    (site) => site.framework === 'cerberus' || site.wrappedByCerberus,
  );
  return {
    scanId: `disc-${generatedAt}`,
    generatedAt,
    root: resolved,
    callSites,
    tools,
    mcpServers,
    riskFlags: riskFlagsOf(tools, mcpServers, anyGuard),
    coverage: coverageOf(callSites, tools),
    errors,
    missingTypeScriptIntegrations: [...MISSING_TYPESCRIPT_INTEGRATIONS],
  };
}

export function renderDiscoveryMarkdown(report: DiscoveryReport): string {
  const lines: string[] = [
    `# Cerberus discovery report`,
    ``,
    `- scan: \`${report.scanId}\``,
    `- root: \`${report.root}\``,
    `- generated: ${report.generatedAt}`,
    `- call sites: ${String(report.coverage.totalCallSites)} (wrapped ${String(report.coverage.wrapped)}, unwrapped ${String(report.coverage.unwrapped)}, coverage ${String(report.coverage.coveragePct)}%)`,
    `- tools: ${String(report.coverage.totalTools)} (guarded ${String(report.coverage.guardedTools)}, unguarded ${String(report.coverage.unguardedTools)})`,
    `- MCP servers: ${String(report.mcpServers.length)}`,
    `- risk flags: ${String(report.riskFlags.length)}`,
    ``,
  ];
  if (report.callSites.length > 0) {
    lines.push(`## Call sites`, ``);
    for (const site of report.callSites) {
      const wrap = site.wrappedByCerberus ? 'guarded' : 'UNGUARDED';
      lines.push(
        `- \`${site.file}:${String(site.line)}\` [${site.framework}] ${site.symbol} (${wrap})`,
      );
    }
    lines.push(``);
  }
  if (report.tools.length > 0) {
    lines.push(`## Tools`, ``);
    for (const tool of report.tools) {
      lines.push(
        `- \`${tool.file}:${String(tool.line)}\` ${tool.name} — ${tool.inferredRisk} — ${tool.guarded ? 'guarded' : 'UNGUARDED'}`,
      );
    }
    lines.push(``);
  }
  if (report.mcpServers.length > 0) {
    lines.push(`## MCP servers`, ``);
    for (const server of report.mcpServers) {
      const cmd = server.command === null ? '' : ` cmd=${server.command}`;
      lines.push(`- ${server.name} (\`${server.configPath}\`${cmd})`);
    }
    lines.push(``);
  }
  if (report.riskFlags.length > 0) {
    lines.push(`## Risk flags`, ``);
    for (const flag of report.riskFlags) {
      lines.push(`- **${flag.kind}** ${flag.name}: ${flag.reason}`);
    }
    lines.push(``);
  }
  if (report.missingTypeScriptIntegrations.length > 0) {
    lines.push(`## Python SDK integrations missing in TypeScript`, ``);
    for (const name of report.missingTypeScriptIntegrations) {
      lines.push(`- ${name}`);
    }
    lines.push(``);
  }
  if (report.errors.length > 0) {
    lines.push(`## Errors`, ``);
    for (const error of report.errors) {
      lines.push(`- ${error}`);
    }
    lines.push(``);
  }
  return lines.join('\n');
}
