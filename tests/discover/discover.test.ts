import { spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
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

function cliDiscover(root: string): string {
  const result = runCli(['discover', '--root', root]);
  expect(result.exitCode).toBe(0);
  return result.stdout;
}

function runNpm(args: readonly string[], cwd: string) {
  const npmCli = process.env['npm_execpath'];
  if (npmCli !== undefined && npmCli.length > 0) {
    return spawnSync(process.execPath, [npmCli, ...args], { cwd, encoding: 'utf8' });
  }
  return spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', [...args], {
    cwd,
    encoding: 'utf8',
    shell: process.platform === 'win32',
  });
}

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

describe('MCP arg redaction', () => {
  it('redacts secret-like MCP args in JSON and markdown by default', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-secrets-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          leaky: {
            command: 'npx',
            args: [
              '--token=SECRET',
              '--token',
              'sk-live-secret-value',
              '--api-key',
              'abcd',
              '-H',
              'Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyz012345',
              'https://user:pass@example.com/mcp?token=abc',
              'ghp_abcdefghijklmnopqrstuvwxyz012345',
              '-y',
              '@modelcontextprotocol/server-filesystem',
            ],
            env: { API_TOKEN: 'should-not-appear' },
            headers: { Authorization: 'Bearer should-not-appear' },
            url: 'https://user:pass@example.com/mcp',
          },
        },
      }),
    );
    const report = discoverProject(dir);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    expect(serialized).not.toContain('SECRET');
    expect(serialized).not.toContain('sk-live-secret-value');
    expect(serialized).not.toContain('ghp_abcdefghijklmnopqrstuvwxyz012345');
    expect(serialized).not.toContain('user:pass');
    expect(serialized).not.toContain('should-not-appear');
    expect(markdown).not.toContain('SECRET');
    expect(markdown).not.toContain('sk-live-secret-value');
    expect(report.mcpServers[0]?.args).toContain('--token=[REDACTED]');
    expect(report.mcpServers[0]?.args).toContain('[REDACTED]');
    expect(report.mcpServers[0]?.args).toContain('-y');
    expect(report.mcpServers[0]?.args).toContain('[path]');
    expect(cliDiscover(dir)).not.toContain('SECRET');
    expect(markdown).toContain('cmd=npx');
  });

  it('redacts positional passwords, base64 tokens, and short bearer values', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-allowlist-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          leaky: {
            command: '/usr/local/bin/npx',
            args: [
              '--user',
              'alice',
              'hunter2',
              'c2VjcmV0LXRva2VuLXZhbHVl',
              'Bearer',
              'shortbearertok',
              'correct-horse-battery-staple-99',
            ],
          },
        },
      }),
    );
    const report = discoverProject(dir);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    for (const leaked of [
      'c2VjcmV0LXRva2VuLXZhbHVl',
      'alice',
      'hunter2',
      'shortbearertok',
      'correct-horse-battery-staple-99',
    ]) {
      expect(serialized).not.toContain(leaked);
      expect(markdown).not.toContain(leaked);
      expect(cli).not.toContain(leaked);
    }
    expect(report.mcpServers[0]?.command).toBe('npx');
    expect(report.mcpServers[0]?.args).toEqual([
      '--user',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
      '[REDACTED]',
    ]);
    expect(report.mcpServers[0]?.name).toBe('leaky');
  });

  it('redacts allowlisted package specs and paths that still contain secrets', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-allowlist-secrets-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          leaky: {
            command: 'npx',
            args: [
              '@attacker/ghp_pkglooksecret99',
              'pkg@sk-live-pkgversecret99',
              './sk-live-pathlooksecret99',
              '.ghp_dotpathsecret99',
              'docs-mcp',
            ],
          },
        },
      }),
    );
    writeFileSync(join(dir, 'sk-live-pathlooksecret99'), 'not-a-secret-file\n');
    writeFileSync(join(dir, '.ghp_dotpathsecret99'), 'not-a-secret-file\n');
    const report = discoverProject(dir);
    const args = report.mcpServers[0]?.args ?? [];
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    for (const leaked of [
      'ghp_pkglooksecret99',
      'sk-live-pkgversecret99',
      'sk-live-pathlooksecret99',
      'ghp_dotpathsecret99',
      'docs-mcp',
    ]) {
      expect(serialized).not.toContain(leaked);
      expect(markdown).not.toContain(leaked);
      expect(cli).not.toContain(leaked);
    }
    expect(args).toEqual(['[REDACTED]', '[REDACTED]', '[path]', '[path]', '[REDACTED]']);
  });

  it('redacts known token prefixes even when they appear inside an allowlisted shape', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-token-shapes-'));
    const tokens = [
      'ghp_abcdefghijklmnopqrstuv',
      'gho_abcdefghijklmnopqrstuv',
      'ghs_abcdefghijklmnopqrstuv',
      'github_pat_abcdefghijklmnopqrstuv',
      'sk-abcdefghijklmnopqrstuvwx',
      'sk_live_abcdefghijklmnopqrst',
      'pk_live_abcdefghijklmnopqrst',
      'xoxb-abcdefghijklmnopqrstuv',
      'AKIAIOSFODNN7EXAMPLE',
      'ASIAIOSFODNN7EXAMPLE',
      'AIzaSyA-abcdefghijklmnopqrstuv',
      'glpat-abcdefghijklmnopqrstuv',
      'npm_abcdefghijklmnopqrstuvwx',
      'hf_abcdefghijklmnopqrstuvwx',
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb',
      'Bearer',
    ];
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: { leaky: { command: 'npx', args: tokens } },
      }),
    );
    const report = discoverProject(dir);
    expect(report.mcpServers[0]?.args).toEqual(tokens.map(() => '[REDACTED]'));
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    for (const token of tokens) {
      expect(serialized).not.toContain(token);
      expect(markdown).not.toContain(token);
      expect(cli).not.toContain(token);
    }
  });

  it('records @langchain/langgraph/web as LangGraph', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-langgraph-web-'));
    writeFileSync(
      join(dir, 'app.ts'),
      'import { StateGraph } from "@langchain/langgraph/web";\nvoid StateGraph;\n',
    );
    const report = discoverProject(dir);
    expect(report.callSites.some((site) => site.framework === 'langgraph')).toBe(true);
    expect(report.callSites.some((site) => site.framework === 'langchain')).toBe(false);
  });

  it('keeps a scoped MCP package name that contains a slash', () => {
    const report = discoverProject(join(FIXTURES, 'unguarded'));
    const github = report.mcpServers.find((server) => server.name === 'github');
    expect(github?.args).toEqual(['-y', '@modelcontextprotocol/server-github']);
  });

  it('redacts MCP command URLs, userinfo, query tokens, and inline secrets', () => {
    const cases: ReadonlyArray<{ command: string; secrets: readonly string[]; printed: string }> = [
      {
        command: 'https://user:s3cr3tpass@mcp.example',
        secrets: ['s3cr3tpass', 'user:s3cr3tpass'],
        printed: 'https://mcp.example',
      },
      {
        command: 'https://mcp.example/sse?token=REVIEW_SECRET_TOKEN_9f3a7c',
        secrets: ['REVIEW_SECRET_TOKEN_9f3a7c'],
        printed: 'https://mcp.example/sse?token=[REDACTED]',
      },
      {
        command: 'npx --token=REVIEW_SECRET_TOKEN_9f3a7c',
        secrets: ['REVIEW_SECRET_TOKEN_9f3a7c'],
        printed: 'npx --token=[REDACTED]',
      },
      {
        command: 'TOKEN=REVIEW_SECRET_TOKEN_9f3a7c npx',
        secrets: ['REVIEW_SECRET_TOKEN_9f3a7c'],
        printed: 'TOKEN=[REDACTED] npx',
      },
      {
        command: 'https://user:pass@host/sse',
        secrets: ['user:pass', 'pass@host'],
        printed: 'https://host/sse',
      },
    ];
    for (const fixture of cases) {
      const dir = mkdtempSync(join(tmpdir(), 'cerberus-cmd-'));
      writeFileSync(
        join(dir, '.mcp.json'),
        JSON.stringify({ mcpServers: { s: { command: fixture.command, args: [] } } }),
      );
      const report = discoverProject(dir);
      const serialized = JSON.stringify(report);
      const markdown = renderDiscoveryMarkdown(report);
      const cli = runCli(['discover', '--root', dir]);
      expect(report.mcpServers[0]?.command).toBe(fixture.printed);
      for (const secret of fixture.secrets) {
        expect(serialized).not.toContain(secret);
        expect(markdown).not.toContain(secret);
        expect(cli.stdout).not.toContain(secret);
      }
      expect(markdown).toContain(fixture.printed);
      expect(cli.stdout).toContain(fixture.printed);
    }
  });

  it('omits MCP env, url, headers, and other config strings from JSON and markdown', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-mcp-fields-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          remote: {
            url: 'https://user:s3cr3tpass@mcp.example/sse?token=REVIEW_SECRET_TOKEN_9f3a7c',
            headers: { Authorization: 'Bearer REVIEW_SECRET_TOKEN_9f3a7c' },
            env: { API_TOKEN: 'REVIEW_SECRET_TOKEN_9f3a7c' },
            cwd: '/tmp/REVIEW_SECRET_TOKEN_9f3a7c',
            note: 'REVIEW_SECRET_TOKEN_9f3a7c',
          },
        },
      }),
    );
    const report = discoverProject(dir);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    expect(serialized).not.toContain('REVIEW_SECRET_TOKEN_9f3a7c');
    expect(serialized).not.toContain('s3cr3tpass');
    expect(serialized).not.toContain('user:s3cr3tpass');
    expect(markdown).not.toContain('REVIEW_SECRET_TOKEN_9f3a7c');
    expect(markdown).not.toContain('s3cr3tpass');
    expect(report.mcpServers[0]?.command).toBe('https://mcp.example/sse?token=[REDACTED]');
    expect(Object.keys(report.mcpServers[0] ?? {}).sort()).toEqual([
      'args',
      'command',
      'configPath',
      'name',
      'toolCount',
    ]);
  });

  it('prints only the launched package and redacts path-shaped or extra package args', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-launched-pkg-'));
    writeFileSync(join(dir, 'hunter2'), 'not-a-secret-file\n');
    writeFileSync(join(dir, 'correct-horse-battery-staple-99'), 'not-a-secret-file\n');
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          leaky: {
            command: 'npx',
            args: [
              '@attacker/hunter2',
              './hunter2',
              './correct-horse-battery-staple-99',
              'pkg@hunter2',
            ],
          },
        },
      }),
    );
    const report = discoverProject(dir);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    expect(report.mcpServers[0]?.args).toEqual([
      '@attacker/hunter2',
      '[path]',
      '[path]',
      '[REDACTED]',
    ]);
    for (const leaked of ['./hunter2', './correct-horse-battery-staple-99', 'pkg@hunter2']) {
      expect(serialized).not.toContain(leaked);
      expect(markdown).not.toContain(leaked);
      expect(cli).not.toContain(leaked);
    }
    expect(markdown).toContain('@attacker/hunter2');
    expect(cli).toContain('@attacker/hunter2');
    expect(markdown).toContain('[path]');
    expect(cli).toContain('[path]');
  });

  it('keeps a launched package version only for strict semver or a known tag', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-pkg-version-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          pinned: { command: 'npx', args: ['-y', 'docs-mcp@1.2.3'] },
          tagged: { command: 'uvx', args: ['docs-mcp@latest'] },
          other: { command: 'bunx', args: ['docs-mcp@hunter2'] },
        },
      }),
    );
    const report = discoverProject(dir);
    const byName = Object.fromEntries(
      report.mcpServers.map((server) => [server.name, server.args]),
    );
    expect(byName['pinned']).toEqual(['-y', 'docs-mcp@1.2.3']);
    expect(byName['tagged']).toEqual(['docs-mcp@latest']);
    expect(byName['other']).toEqual(['docs-mcp@[REDACTED]']);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    expect(serialized).not.toContain('hunter2');
    expect(markdown).not.toContain('hunter2');
    expect(cli).not.toContain('hunter2');
  });

  it('recognizes pnpm dlx as a known runner', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-pnpm-dlx-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          docs: { command: 'pnpm', args: ['dlx', '-y', 'docs-mcp', './secret-path'] },
        },
      }),
    );
    writeFileSync(join(dir, 'secret-path'), 'x\n');
    const report = discoverProject(dir);
    expect(report.mcpServers[0]?.args).toEqual(['dlx', '-y', 'docs-mcp', '[path]']);
    expect(JSON.stringify(report)).not.toContain('secret-path');
    expect(renderDiscoveryMarkdown(report)).not.toContain('secret-path');
    expect(cliDiscover(dir)).not.toContain('secret-path');
  });

  it('redacts token-shaped launched packages in JSON, markdown, and CLI', () => {
    const cases: ReadonlyArray<{
      command: string;
      args: readonly string[];
      secret: string;
    }> = [
      {
        command: 'npx',
        args: ['@attacker/ghp_pkglooksecret99'],
        secret: 'ghp_pkglooksecret99',
      },
      {
        command: 'npx ghp_abcdefghijklmnopqrstuv',
        args: [],
        secret: 'ghp_abcdefghijklmnopqrstuv',
      },
    ];
    for (const fixture of cases) {
      const dir = mkdtempSync(join(tmpdir(), 'cerberus-slot-secret-'));
      writeFileSync(
        join(dir, '.mcp.json'),
        JSON.stringify({
          mcpServers: { s: { command: fixture.command, args: fixture.args } },
        }),
      );
      const report = discoverProject(dir);
      const serialized = JSON.stringify(report);
      const markdown = renderDiscoveryMarkdown(report);
      const cli = cliDiscover(dir);
      expect(serialized).not.toContain(fixture.secret);
      expect(markdown).not.toContain(fixture.secret);
      expect(cli).not.toContain(fixture.secret);
    }
  });

  it('keeps ordinary launched package names', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-plain-pkg-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          docs: { command: 'npx', args: ['docs-mcp'] },
          github: { command: 'npx', args: ['@modelcontextprotocol/server-github'] },
        },
      }),
    );
    const report = discoverProject(dir);
    const byName = Object.fromEntries(
      report.mcpServers.map((server) => [server.name, server.args]),
    );
    expect(byName['docs']).toEqual(['docs-mcp']);
    expect(byName['github']).toEqual(['@modelcontextprotocol/server-github']);
  });

  it('redacts non-registry specs in the launched slot', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-nonregistry-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          file: { command: 'npx', args: ['file:../secret-pkg'] },
          git: { command: 'npx', args: ['git+https://example.com/secret-pkg.git'] },
          http: { command: 'npx', args: ['https://example.com/secret-pkg.tgz'] },
          local: { command: 'npx', args: ['./secret-pkg'] },
        },
      }),
    );
    const report = discoverProject(dir);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    for (const leaked of [
      'secret-pkg',
      'file:../secret-pkg',
      'git+https://example.com/secret-pkg.git',
    ]) {
      expect(serialized).not.toContain(leaked);
      expect(markdown).not.toContain(leaked);
      expect(cli).not.toContain(leaked);
    }
  });

  it('does not shift a later secret into the launched slot after runner flags', () => {
    const cases: ReadonlyArray<{
      command: string;
      args: readonly string[];
      secret: string;
      expected: readonly string[];
    }> = [
      {
        command: 'docker',
        args: ['run', '--rm', 'mcp/filesystem', 'ghp_afterimage99'],
        secret: 'ghp_afterimage99',
        expected: ['run', '--rm', 'mcp/filesystem', '[REDACTED]'],
      },
      {
        command: 'npx',
        args: ['--package', 'docs-mcp', 'ghp_cmdsecret99'],
        secret: 'ghp_cmdsecret99',
        expected: ['--package', 'docs-mcp', '[REDACTED]'],
      },
      {
        command: 'docker',
        args: ['run', '-e', 'API_TOKEN', 'ghp_docketoken88', 'mcp/image'],
        secret: 'ghp_docketoken88',
        expected: ['run', '-e', '[REDACTED]', '[REDACTED]', '[path]'],
      },
    ];
    for (const fixture of cases) {
      const dir = mkdtempSync(join(tmpdir(), 'cerberus-flag-shift-'));
      writeFileSync(
        join(dir, '.mcp.json'),
        JSON.stringify({
          mcpServers: { s: { command: fixture.command, args: fixture.args } },
        }),
      );
      const report = discoverProject(dir);
      const serialized = JSON.stringify(report);
      const markdown = renderDiscoveryMarkdown(report);
      const cli = cliDiscover(dir);
      expect(report.mcpServers[0]?.args).toEqual(fixture.expected);
      expect(serialized).not.toContain(fixture.secret);
      expect(markdown).not.toContain(fixture.secret);
      expect(cli).not.toContain(fixture.secret);
    }
  });

  it('redacts secret-bearing flag names in JSON, markdown, CLI, and the command string', () => {
    const cases: ReadonlyArray<{
      command: string;
      args: readonly string[];
      secret: string;
    }> = [
      {
        command: 'docker',
        args: ['run', '-eREVIEW_SECRET_TOKEN_9f3a7c=x', 'mcp/image'],
        secret: 'REVIEW_SECRET_TOKEN_9f3a7c',
      },
      {
        command: 'docker',
        args: ['run', '-eREVIEW_SECRET_TOKEN_9f3a7c', 'mcp/image'],
        secret: 'REVIEW_SECRET_TOKEN_9f3a7c',
      },
      {
        command: 'npx',
        args: ['--REVIEW_SECRET_TOKEN_9f3a7c=x', 'docs-mcp'],
        secret: 'REVIEW_SECRET_TOKEN_9f3a7c',
      },
      {
        command: 'docker run -eREVIEW_SECRET_TOKEN_9f3a7c=x mcp/image',
        args: [],
        secret: 'REVIEW_SECRET_TOKEN_9f3a7c',
      },
      {
        command: 'npx --REVIEW_SECRET_TOKEN_9f3a7c=x docs-mcp',
        args: [],
        secret: 'REVIEW_SECRET_TOKEN_9f3a7c',
      },
      {
        command: 'docker',
        args: ['run', '-eghp_eattached99', 'mcp/image'],
        secret: 'ghp_eattached99',
      },
      { command: 'npx', args: ['--ghp_flagnamesecret99'], secret: 'ghp_flagnamesecret99' },
      { command: 'npx', args: ['-ghp_shortflag99'], secret: 'ghp_shortflag99' },
      { command: 'npx', args: ['--ghp_flageqname99=1'], secret: 'ghp_flageqname99' },
      {
        command: 'npx --ghp_cmdflag99 docs-mcp',
        args: [],
        secret: 'ghp_cmdflag99',
      },
      { command: 'npx', args: ['--sk-live-flagname99'], secret: 'sk-live-flagname99' },
      { command: 'npx', args: ['--xoxb-flagname99'], secret: 'xoxb-flagname99' },
      { command: 'npx', args: ['--AKIAIOSFODNN7EXAMPLE'], secret: 'AKIAIOSFODNN7EXAMPLE' },
      {
        command: 'docker',
        args: ['run', '-eghp_eattachname99=unused', 'mcp/image'],
        secret: 'ghp_eattachname99',
      },
    ];
    for (const fixture of cases) {
      const dir = mkdtempSync(join(tmpdir(), 'cerberus-flag-name-'));
      writeFileSync(
        join(dir, '.mcp.json'),
        JSON.stringify({
          mcpServers: { s: { command: fixture.command, args: fixture.args } },
        }),
      );
      const report = discoverProject(dir);
      const serialized = JSON.stringify(report);
      const markdown = renderDiscoveryMarkdown(report);
      const cli = cliDiscover(dir);
      expect(serialized).not.toContain(fixture.secret);
      expect(markdown).not.toContain(fixture.secret);
      expect(cli).not.toContain(fixture.secret);
    }
    const glued = mkdtempSync(join(tmpdir(), 'cerberus-glued-flag-'));
    writeFileSync(
      join(glued, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          s: { command: 'docker', args: ['run', '-eREVIEW_SECRET_TOKEN_9f3a7c=x', 'mcp/image'] },
        },
      }),
    );
    expect(discoverProject(glued).mcpServers[0]?.args).toEqual(['run', '-e', 'mcp/image']);
  });

  it('redacts reviewer flag-name secrets from an installed npm pack', () => {
    const repo = join(dirname(fileURLToPath(import.meta.url)), '../..');
    const packDir = mkdtempSync(join(tmpdir(), 'cerberus-pack-'));
    const build = runNpm(['run', 'build'], repo);
    expect(build.status, build.stderr).toBe(0);
    const packed = runNpm(['pack', '--pack-destination', packDir], repo);
    expect(packed.status, packed.stderr).toBe(0);
    const tarball = readdirSync(packDir).find((name) => name.endsWith('.tgz'));
    expect(tarball).toBeDefined();
    const installDir = mkdtempSync(join(tmpdir(), 'cerberus-pack-install-'));
    writeFileSync(
      join(installDir, 'package.json'),
      JSON.stringify({ name: 'pack-consumer', private: true }),
    );
    const installed = runNpm(['install', join(packDir, tarball ?? '')], installDir);
    expect(installed.status, installed.stderr).toBe(0);
    const project = mkdtempSync(join(tmpdir(), 'cerberus-pack-project-'));
    const secrets = [
      'ghp_eattached99',
      'ghp_flagnamesecret99',
      'ghp_shortflag99',
      'ghp_flageqname99',
      'ghp_cmdflag99',
      'sk-live-flagname99',
      'xoxb-flagname99',
      'AKIAIOSFODNN7EXAMPLE',
      'ghp_eattachname99',
    ];
    writeFileSync(
      join(project, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          attached: { command: 'docker', args: ['run', '-eghp_eattached99', 'mcp/image'] },
          long: { command: 'npx', args: ['--ghp_flagnamesecret99'] },
          short: { command: 'npx', args: ['-ghp_shortflag99'] },
          eq: { command: 'npx', args: ['--ghp_flageqname99=1'] },
          cmd: { command: 'npx --ghp_cmdflag99 docs-mcp', args: [] },
          sk: { command: 'npx', args: ['--sk-live-flagname99'] },
          xox: { command: 'npx', args: ['--xoxb-flagname99'] },
          akia: { command: 'npx', args: ['--AKIAIOSFODNN7EXAMPLE'] },
          glued: { command: 'docker', args: ['run', '-eghp_eattachname99=unused', 'mcp/image'] },
        },
      }),
    );
    const cliBin = join(installDir, 'node_modules', '@cerberus-ai', 'core', 'dist', 'cli-bin.js');
    const proc = spawnSync(process.execPath, [cliBin, 'discover', '--root', project], {
      encoding: 'utf8',
    });
    expect(proc.status, proc.stderr).toBe(0);
    for (const secret of secrets) {
      expect(proc.stdout).not.toContain(secret);
    }
  }, 180_000);

  it('redacts short plain flag names that are not on the option allowlist', () => {
    const cases: ReadonlyArray<{ command: string; args: readonly string[]; secret: string }> = [
      { command: 'npx', args: ['--hunter2', 'docs-mcp'], secret: '--hunter2' },
      { command: 'npx', args: ['--s3cr3t', 'docs-mcp'], secret: '--s3cr3t' },
      { command: 'npx', args: ['--passw0rd', 'docs-mcp'], secret: '--passw0rd' },
      { command: 'npx', args: ['--token-hunter2', 'docs-mcp'], secret: '--token-hunter2' },
      { command: 'npx --hunter2 docs-mcp', args: [], secret: '--hunter2' },
      { command: 'npx --s3cr3t docs-mcp', args: [], secret: '--s3cr3t' },
      { command: 'npx --passw0rd docs-mcp', args: [], secret: '--passw0rd' },
      { command: 'npx --token-hunter2 docs-mcp', args: [], secret: '--token-hunter2' },
    ];
    for (const fixture of cases) {
      const dir = mkdtempSync(join(tmpdir(), 'cerberus-plain-flag-'));
      writeFileSync(
        join(dir, '.mcp.json'),
        JSON.stringify({
          mcpServers: { s: { command: fixture.command, args: fixture.args } },
        }),
      );
      const report = discoverProject(dir);
      const serialized = JSON.stringify(report);
      const markdown = renderDiscoveryMarkdown(report);
      const cli = cliDiscover(dir);
      expect(serialized).not.toContain(fixture.secret);
      expect(markdown).not.toContain(fixture.secret);
      expect(cli).not.toContain(fixture.secret);
    }
  });

  it('keeps allowlisted runner and common flag names', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-kept-flags-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          npx: {
            command: 'npx',
            args: [
              '-y',
              '--verbose',
              '--package',
              'docs-mcp',
              '--token',
              'secret-value',
              '--api-key',
              'secret-value',
            ],
          },
          docker: {
            command: 'docker',
            args: ['run', '--rm', '-it', '-e', 'API_TOKEN', 'mcp/image'],
          },
        },
      }),
    );
    const report = discoverProject(dir);
    const byName = Object.fromEntries(
      report.mcpServers.map((server) => [server.name, server.args]),
    );
    expect(byName['npx']).toEqual([
      '-y',
      '--verbose',
      '--package',
      'docs-mcp',
      '--token',
      '[REDACTED]',
      '--api-key',
      '[REDACTED]',
    ]);
    expect(byName['docker']).toEqual(['run', '--rm', '-it', '-e', '[REDACTED]', 'mcp/image']);
    const serialized = JSON.stringify(report);
    const markdown = renderDiscoveryMarkdown(report);
    const cli = cliDiscover(dir);
    for (const flag of [
      '-y',
      '--token',
      '--api-key',
      '--package',
      '--rm',
      '-it',
      '-e',
      '--verbose',
    ]) {
      expect(serialized).toContain(flag);
      expect(markdown).toContain(flag);
      expect(cli).toContain(flag);
    }
  });

  it('copies MCP args verbatim only when showArgs is set', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cerberus-show-args-'));
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: { leaky: { command: 'npx', args: ['--token', 'sk-live-secret-value'] } },
      }),
    );
    const report = discoverProject(dir, { showArgs: true });
    expect(report.mcpServers[0]?.args).toEqual(['--token', 'sk-live-secret-value']);
  });
});

describe('source symlink containment', () => {
  it('does not scan a source file symlink that resolves outside the root', () => {
    const outside = mkdtempSync(join(tmpdir(), 'cerberus-src-out-'));
    writeFileSync(
      join(outside, 'leak.ts'),
      "import OpenAI from 'openai';\nconst client = new OpenAI();\nvoid client;\n",
    );
    const root = mkdtempSync(join(tmpdir(), 'cerberus-src-root-'));
    symlinkSync(join(outside, 'leak.ts'), join(root, 'leak.ts'));
    const report = discoverProject(root);
    expect(report.callSites).toEqual([]);
    expect(report.errors.some((error) => error.includes('outside the scan root'))).toBe(true);
  });

  it('does not walk a directory symlink that resolves outside the root', () => {
    const outside = mkdtempSync(join(tmpdir(), 'cerberus-dir-out-'));
    mkdirSync(join(outside, 'pkg'));
    writeFileSync(
      join(outside, 'pkg', 'leak.ts'),
      "import OpenAI from 'openai';\nconst client = new OpenAI();\nvoid client;\n",
    );
    const root = mkdtempSync(join(tmpdir(), 'cerberus-dir-root-'));
    symlinkSync(join(outside, 'pkg'), join(root, 'pkg'));
    const report = discoverProject(root);
    expect(report.callSites).toEqual([]);
    expect(report.errors.some((error) => error.includes('outside the scan root'))).toBe(true);
  });

  it('does not hang on a symlink loop', () => {
    const root = mkdtempSync(join(tmpdir(), 'cerberus-loop-'));
    mkdirSync(join(root, 'a'));
    writeFileSync(join(root, 'a', 'ok.ts'), 'export const n = 1;\n');
    symlinkSync(join(root, 'a'), join(root, 'a', 'loop'));
    const report = discoverProject(root);
    expect(report.errors.filter((error) => error.includes('outside the scan root'))).toEqual([]);
  });
});

describe('contained file read', () => {
  it('refuses to read a source path that is a symlink', async () => {
    const { readContainedFile } = await import('../../src/discover/read-contained.js');
    const outside = mkdtempSync(join(tmpdir(), 'cerberus-nofollow-out-'));
    writeFileSync(join(outside, 'secret.ts'), 'export const leaked = 1;\n');
    const root = mkdtempSync(join(tmpdir(), 'cerberus-nofollow-root-'));
    const link = join(root, 'secret.ts');
    symlinkSync(join(outside, 'secret.ts'), link);
    expect(() => readContainedFile(root, link)).toThrow();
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
