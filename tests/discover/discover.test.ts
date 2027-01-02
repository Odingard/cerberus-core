import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { runCli } from '../../src/cli.js';
import {
  discoverProject,
  MISSING_TYPESCRIPT_INTEGRATIONS,
  renderDiscoveryMarkdown,
} from '../../src/discover/index.js';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), 'fixtures');

describe('discoverProject', () => {
  it('finds LangChain, LangGraph, CrewAI, and OpenAI call sites in the unguarded fixture', () => {
    const report = discoverProject(join(FIXTURES, 'unguarded'));
    const frameworks = new Set(report.callSites.map((site) => site.framework));
    expect(frameworks.has('langchain')).toBe(true);
    expect(frameworks.has('langgraph')).toBe(true);
    expect(frameworks.has('crewai')).toBe(true);
    expect(frameworks.has('openai')).toBe(true);
    expect(report.callSites.every((site) => site.wrappedByCerberus === false)).toBe(true);
  });

  it('records unguarded private-read, untrusted-fetch, and outbound tools as risk flags', () => {
    const report = discoverProject(join(FIXTURES, 'unguarded'));
    const kinds = new Set(report.riskFlags.map((flag) => flag.kind));
    expect(kinds.has('read-private')).toBe(true);
    expect(kinds.has('read-untrusted')).toBe(true);
    expect(kinds.has('outbound')).toBe(true);
    expect(report.tools.map((tool) => tool.name).sort()).toEqual([
      'fetchUrl',
      'readDatabase',
      'sendEmail',
    ]);
  });

  it('parses .mcp.json, Cursor mcp.json, VS Code settings, and claude_desktop_config.json', () => {
    const report = discoverProject(join(FIXTURES, 'unguarded'));
    const names = report.mcpServers.map((server) => server.name).sort();
    expect(names).toEqual(['cursor-docs', 'desktop-fs', 'filesystem', 'github', 'vscode-memory']);
    expect(report.riskFlags.some((flag) => flag.kind === 'unguarded-mcp-server')).toBe(true);
  });

  it('inventories executor-map keys used by guard()', () => {
    const report = discoverProject(join(FIXTURES, 'executors'));
    expect(report.tools.map((tool) => tool.name).sort()).toEqual([
      'fetchUrl',
      'readDatabase',
      'sendEmail',
    ]);
    expect(report.tools.every((tool) => tool.guarded)).toBe(true);
  });

  it('marks tools guarded when the same file calls a Cerberus adapter', () => {
    const report = discoverProject(join(FIXTURES, 'guarded'));
    expect(report.tools.every((tool) => tool.guarded)).toBe(true);
    expect(report.riskFlags.filter((flag) => flag.kind !== 'unguarded-mcp-server')).toEqual([]);
    expect(report.callSites.some((site) => site.symbol === 'guardLangChain')).toBe(true);
  });

  it('does not classify unrelated create() or ClientSession() as agent call sites', () => {
    const report = discoverProject(join(FIXTURES, 'negative'));
    expect(report.callSites).toEqual([]);
    expect(report.tools).toEqual([]);
  });

  it('keeps scanning a syntactically broken source file and still records the LangChain import', () => {
    const report = discoverProject(join(FIXTURES, 'broken'));
    expect(report.callSites.some((site) => site.framework === 'langchain')).toBe(true);
  });

  it('returns an error for a missing root', () => {
    const report = discoverProject(join(FIXTURES, 'does-not-exist'));
    expect(report.callSites).toEqual([]);
    expect(report.errors.length).toBeGreaterThan(0);
  });

  it('does not scan the home directory unless includeMcpHome is set', () => {
    const report = discoverProject(join(FIXTURES, 'guarded'));
    expect(report.mcpServers).toEqual([]);
  });

  it('lists Python SDK integrations that are still missing in TypeScript', () => {
    const report = discoverProject(join(FIXTURES, 'guarded'));
    expect(report.missingTypeScriptIntegrations).toEqual([...MISSING_TYPESCRIPT_INTEGRATIONS]);
    expect(MISSING_TYPESCRIPT_INTEGRATIONS).toEqual(['AutoGen', 'LlamaIndex']);
  });

  it('renders markdown that includes risk flags and coverage', () => {
    const report = discoverProject(join(FIXTURES, 'unguarded'));
    const markdown = renderDiscoveryMarkdown(report);
    expect(markdown).toContain('# Cerberus discovery report');
    expect(markdown).toContain('Risk flags');
    expect(markdown).toContain('UNGUARDED');
  });

  it('never imports network or child_process modules', () => {
    const source = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../../src/discover/static.ts'),
      'utf8',
    );
    expect(source).not.toMatch(
      /from 'node:child_process'|from 'node:net'|from 'node:http'|fetch\(/,
    );
  });
});

describe('cerberus discover CLI', () => {
  it('prints markdown and JSON when no output paths are given', () => {
    const result = runCli(['discover', '--root', join(FIXTURES, 'unguarded')]);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('# Cerberus discovery report');
    expect(result.stdout).toContain('"callSites"');
  });

  it('writes JSON and markdown files when paths are given', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-discover-'));
    const jsonPath = join(dir, 'inventory.json');
    const markdownPath = join(dir, 'inventory.md');
    const result = runCli([
      'discover',
      '--root',
      join(FIXTURES, 'unguarded'),
      '--json',
      jsonPath,
      '--markdown',
      markdownPath,
    ]);
    expect(result.exitCode).toBe(0);
    const parsed: unknown = JSON.parse(readFileSync(jsonPath, 'utf8')) as unknown;
    expect(parsed).toMatchObject({ root: discoverProject(join(FIXTURES, 'unguarded')).root });
    expect(readFileSync(markdownPath, 'utf8')).toContain('# Cerberus discovery report');
  });

  it('rejects an unknown command', () => {
    const result = runCli(['explode']);
    expect(result.exitCode).toBe(2);
    expect(result.stderr).toContain('unknown command');
  });

  it('prints help for --help', () => {
    const result = runCli(['--help']);
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toContain('cerberus discover');
  });

  it('runs through an extensionless npm-style bin symlink', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-bin-'));
    const target = join(dirname(fileURLToPath(import.meta.url)), '../../src/cli-bin.ts');
    const bin = join(dir, 'cerberus');
    const launch = process.platform === 'win32' ? target : bin;
    if (process.platform !== 'win32') {
      symlinkSync(target, bin);
    }
    const jsonPath = join(dir, 'inventory.json');
    const proc = spawnSync(
      process.execPath,
      [
        '--import',
        'tsx',
        launch,
        'discover',
        '--root',
        join(FIXTURES, 'unguarded'),
        '--json',
        jsonPath,
      ],
      { encoding: 'utf8' },
    );
    expect(proc.status).toBe(0);
    expect(readFileSync(jsonPath, 'utf8')).toContain('"callSites"');
  });
});

describe('malformed MCP JSON', () => {
  it('records a parse error and continues', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-mcp-'));
    writeFileSync(join(dir, '.mcp.json'), '{not json');
    const report = discoverProject(dir);
    expect(report.errors.some((error) => error.includes('.mcp.json'))).toBe(true);
    expect(report.mcpServers).toEqual([]);
  });
});

describe('MCP symlink escape', () => {
  it('does not read an MCP config whose real path is outside the scan root', () => {
    const outside = mkdtempSync(join(tmpdir(), 'cerberus-outside-'));
    writeFileSync(
      join(outside, 'secret-mcp.json'),
      JSON.stringify({ mcpServers: { leaked: { command: 'npx', args: ['secret'] } } }),
    );
    const root = mkdtempSync(join(tmpdir(), 'cerberus-root-'));
    mkdirSync(root, { recursive: true });
    symlinkSync(join(outside, 'secret-mcp.json'), join(root, '.mcp.json'));
    const report = discoverProject(root);
    expect(report.mcpServers).toEqual([]);
    expect(report.errors.some((error) => error.includes('outside the scan root'))).toBe(true);
  });
});
