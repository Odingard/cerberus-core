/** Allowlist MCP command output so discovery inventories cannot print secrets. */

import { isAbsolute, relative, resolve, sep } from 'node:path';

const REDACTED = '[REDACTED]';

const BOOLEAN_SWITCHES = new Set([
  '-y',
  '--yes',
  '-h',
  '--help',
  '-v',
  '--verbose',
  '--quiet',
  '-q',
]);

const PACKAGE_SPEC = /^(?:@[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9._-]+)(?:@[a-z0-9._+-]+)?$/i;

function isPackageSpec(value: string): boolean {
  if (value.startsWith('@') && value.includes('/')) {
    return PACKAGE_SPEC.test(value);
  }
  return value.includes('@') && PACKAGE_SPEC.test(value);
}

function isProjectPath(value: string, root: string): boolean {
  if (value.startsWith('-') || value.includes('://') || value.includes('\0')) {
    return false;
  }
  if (!value.includes('/') && !value.includes('\\') && !value.startsWith('.')) {
    return false;
  }
  const resolved = resolve(root, value);
  const rel = relative(root, resolved);
  return rel === '' || (!rel.startsWith(`..${sep}`) && rel !== '..' && !isAbsolute(rel));
}

function flagName(arg: string): string {
  const eq = arg.indexOf('=');
  return eq === -1 ? arg : arg.slice(0, eq);
}

/** Keep only command basenames. */
export function redactMcpCommand(command: string | null): string | null {
  if (command === null) {
    return null;
  }
  const trimmed = command.trim();
  if (trimmed.length === 0) {
    return trimmed;
  }
  const parts = trimmed.split(/[\\/]/);
  return parts[parts.length - 1] ?? trimmed;
}

/**
 * Print flag names, boolean switches, package specs, and in-project paths.
 * Every other value becomes `[REDACTED]`.
 */
export function redactMcpArgs(args: readonly string[], root: string): string[] {
  return args.map((arg) => {
    if (BOOLEAN_SWITCHES.has(arg)) {
      return arg;
    }
    if (arg.startsWith('-')) {
      const name = flagName(arg);
      return arg.includes('=') ? `${name}=${REDACTED}` : name;
    }
    if (isPackageSpec(arg) || isProjectPath(arg, root)) {
      return arg;
    }
    return REDACTED;
  });
}
