/** Allowlist MCP command output so discovery inventories cannot print secrets. */

import { existsSync, realpathSync } from 'node:fs';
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

const NPM_NAME = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const DIST_TAG = /^[a-zA-Z][a-zA-Z0-9._-]*$/;
const SEMVER =
  /^(?:\^|~|>=|<=|>|<|=)?v?\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$|^\*$|^\d+\.x$|^\d+\.\d+\.x$/;

const TOKEN_PREFIX =
  /(?:ghp_|gho_|ghs_|github_pat_|sk_live_|pk_live_|sk-|xox[abprs]-|AKIA|ASIA|AIza|glpat-|npm_|hf_|eyJ|Bearer\b)/;

/** Slash is excluded so package and path separators do not form one entropy run. */
const HIGH_ENTROPY_RUN = /[A-Za-z0-9+=_-]{20,}/g;

const URL_SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const ENV_ASSIGNMENT = /^([A-Za-z_][A-Za-z0-9_]*)=/;
const COMMAND_BASENAME = /^[A-Za-z0-9._+-]+$/;

function shannonEntropy(value: string): number {
  if (value.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const char of value) {
    counts.set(char, (counts.get(char) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** True when a printable value still looks like a credential. */
export function looksLikeSecret(value: string): boolean {
  if (TOKEN_PREFIX.test(value)) {
    return true;
  }
  const runs = value.match(HIGH_ENTROPY_RUN) ?? [];
  return runs.some((run) => shannonEntropy(run) >= 3.85);
}

function splitPackageSpec(value: string): { name: string; version?: string } | undefined {
  if (value.startsWith('@')) {
    const slash = value.indexOf('/');
    if (slash === -1) {
      return undefined;
    }
    const versionAt = value.indexOf('@', slash);
    if (versionAt === -1) {
      return { name: value };
    }
    return { name: value.slice(0, versionAt), version: value.slice(versionAt + 1) };
  }
  const versionAt = value.indexOf('@');
  if (versionAt === -1) {
    return { name: value };
  }
  return { name: value.slice(0, versionAt), version: value.slice(versionAt + 1) };
}

/**
 * Unscoped names print only when they look like package ids (`docs-mcp`),
 * not bare words (`alice`, `hunter2`) or passphrase-shaped hyphen runs.
 */
function isPrintableUnscopedName(name: string): boolean {
  if (!/[-_.]/.test(name)) {
    return false;
  }
  return name.split(/[-_.]/).filter((part) => part.length > 0).length < 4;
}

function isPackageSpec(value: string): boolean {
  const parsed = splitPackageSpec(value);
  if (parsed === undefined || !NPM_NAME.test(parsed.name)) {
    return false;
  }
  if (parsed.version !== undefined) {
    return SEMVER.test(parsed.version) || DIST_TAG.test(parsed.version);
  }
  if (parsed.name.startsWith('@')) {
    return true;
  }
  return isPrintableUnscopedName(parsed.name);
}

function packageParts(value: string): string[] {
  const parsed = splitPackageSpec(value);
  if (parsed === undefined) {
    return [value];
  }
  const nameParts = parsed.name.replace(/^@/, '').split('/');
  return parsed.version === undefined ? nameParts : [...nameParts, parsed.version];
}

function isExistingProjectPath(value: string, root: string): boolean {
  if (value.startsWith('-') || value.includes('://') || value.includes('\0')) {
    return false;
  }
  if (!value.includes('/') && !value.includes('\\') && !value.startsWith('.')) {
    return false;
  }
  const resolved = resolve(root, value);
  if (!existsSync(resolved)) {
    return false;
  }
  try {
    const realRoot = realpathSync(root);
    const realValue = realpathSync(resolved);
    const rel = relative(realRoot, realValue);
    return rel === '' || (!rel.startsWith(`..${sep}`) && rel !== '..' && !isAbsolute(rel));
  } catch {
    return false;
  }
}

function pathSegments(value: string): string[] {
  return value.split(/[\\/]/).filter((part) => part.length > 0 && part !== '.' && part !== '..');
}

function allowlistedValueIsSafe(value: string, parts: readonly string[]): boolean {
  if (looksLikeSecret(value)) {
    return false;
  }
  return parts.every((part) => !looksLikeSecret(part));
}

function flagName(arg: string): string {
  const eq = arg.indexOf('=');
  return eq === -1 ? arg : arg.slice(0, eq);
}

function redactUrl(value: string): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return REDACTED;
  }
  const host = looksLikeSecret(url.hostname) ? REDACTED : url.host;
  const segments = url.pathname
    .split('/')
    .filter((part) => part.length > 0)
    .map((part) => {
      let decoded = part;
      try {
        decoded = decodeURIComponent(part);
      } catch {
        decoded = part;
      }
      return looksLikeSecret(part) || looksLikeSecret(decoded) ? REDACTED : part;
    });
  let out = `${url.protocol}//${host}`;
  if (segments.length > 0) {
    out += `/${segments.join('/')}`;
  }
  const query = [...url.searchParams.keys()].map((key) => {
    const safeKey = looksLikeSecret(key) ? REDACTED : key;
    return `${safeKey}=${REDACTED}`;
  });
  if (query.length > 0) {
    out += `?${query.join('&')}`;
  }
  if (url.hash.length > 1) {
    out += `#${REDACTED}`;
  }
  return out;
}

function redactAllowlistedToken(token: string, root: string): string | undefined {
  if (BOOLEAN_SWITCHES.has(token)) {
    return looksLikeSecret(token) ? REDACTED : token;
  }
  if (token.startsWith('-')) {
    const name = flagName(token);
    return token.includes('=') ? `${name}=${REDACTED}` : name;
  }
  if (isPackageSpec(token) && allowlistedValueIsSafe(token, packageParts(token))) {
    return token;
  }
  if (isExistingProjectPath(token, root) && allowlistedValueIsSafe(token, pathSegments(token))) {
    return token;
  }
  return undefined;
}

function redactCommandToken(token: string, root: string): string {
  if (URL_SCHEME.test(token)) {
    return redactUrl(token);
  }
  const assignment = ENV_ASSIGNMENT.exec(token);
  if (assignment !== null && !token.startsWith('-')) {
    return `${assignment[1]}=${REDACTED}`;
  }
  const allowlisted = redactAllowlistedToken(token, root);
  if (allowlisted !== undefined) {
    return allowlisted;
  }
  const parts = token.split(/[\\/]/);
  const base = parts[parts.length - 1] ?? token;
  if (base.length === 0 || looksLikeSecret(base) || looksLikeSecret(token)) {
    return REDACTED;
  }
  if (token.includes('/') || token.includes('\\')) {
    return COMMAND_BASENAME.test(base) ? base : REDACTED;
  }
  return COMMAND_BASENAME.test(token) ? token : REDACTED;
}

/**
 * Print a URL as scheme://host[:port] plus safe path segments, drop userinfo,
 * and redact query or fragment values. Whitespace commands are tokenized.
 * Other commands print a secret-checked basename.
 */
export function redactMcpCommand(command: string | null, root: string): string | null {
  if (command === null) {
    return null;
  }
  const trimmed = command.trim();
  if (trimmed.length === 0) {
    return trimmed;
  }
  if (URL_SCHEME.test(trimmed) && !/\s/.test(trimmed)) {
    return redactUrl(trimmed);
  }
  if (/\s/.test(trimmed)) {
    return trimmed
      .split(/\s+/)
      .map((token) => redactCommandToken(token, root))
      .join(' ');
  }
  return redactCommandToken(trimmed, root);
}

/**
 * Print flag names, boolean switches, valid package specs, and existing
 * in-project paths. Every printed value is also secret-checked.
 */
export function redactMcpArgs(args: readonly string[], root: string): string[] {
  return args.map((arg) => {
    if (URL_SCHEME.test(arg)) {
      return redactUrl(arg);
    }
    return redactAllowlistedToken(arg, root) ?? REDACTED;
  });
}

/** Omit a server name that itself looks like a credential. */
export function redactMcpServerName(name: string): string {
  return looksLikeSecret(name) ? REDACTED : name;
}
