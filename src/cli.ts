/**
 * cerberus CLI — currently `discover`.
 * Read-only: no network, no execution of project code.
 * The npm bin entry is `cli-bin.ts`, which always invokes {@link runCli}.
 */

import { writeFileSync } from 'node:fs';
import { discoverProject, renderDiscoveryMarkdown } from './discover/index.js';

export interface CliResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

function helpText(): string {
  return [
    'Usage: cerberus discover [--root DIR] [--json PATH] [--markdown PATH] [--include-mcp-home] [--show-args]',
    '',
    'Statically scan a project for AI agents, tools, and MCP configs.',
    'Read-only: no network and no execution of project code.',
    'MCP command and args are redacted by default. --show-args copies them verbatim and is unsafe.',
    '',
  ].join('\n');
}

function argValue(argv: readonly string[], flag: string): string | undefined {
  const index = argv.indexOf(flag);
  if (index === -1) {
    return undefined;
  }
  return argv[index + 1];
}

/** Run the CLI and return captured output. Does not call process.exit. */
export function runCli(argv: readonly string[]): CliResult {
  const command = argv[0];
  if (command === undefined || command === '--help' || command === '-h') {
    return { exitCode: 0, stdout: helpText(), stderr: '' };
  }
  if (command !== 'discover') {
    return { exitCode: 2, stdout: '', stderr: `unknown command: ${command}\n${helpText()}` };
  }

  const rest = argv.slice(1);
  if (rest.includes('--help') || rest.includes('-h')) {
    return { exitCode: 0, stdout: helpText(), stderr: '' };
  }

  const root = argValue(rest, '--root') ?? argValue(rest, '-r') ?? '.';
  const jsonPath = argValue(rest, '--json');
  const markdownPath = argValue(rest, '--markdown');
  const includeMcpHome = rest.includes('--include-mcp-home');
  const showArgs = rest.includes('--show-args');
  const report = discoverProject(root, { includeMcpHome, showArgs });
  const json = `${JSON.stringify(report, null, 2)}\n`;
  const markdown = renderDiscoveryMarkdown(report);

  if (jsonPath !== undefined) {
    writeFileSync(jsonPath, json);
  }
  if (markdownPath !== undefined) {
    writeFileSync(markdownPath, markdown);
  }

  if (jsonPath === undefined && markdownPath === undefined) {
    return { exitCode: 0, stdout: `${markdown}\n${json}`, stderr: '' };
  }
  return { exitCode: 0, stdout: '', stderr: '' };
}
