/** Deterministic MCP command and argument output for discovery inventories. */

const REDACTED = '[REDACTED]';
const PATH_PLACEHOLDER = '[path]';

/**
 * Known package runners. A two-token runner needs its subcommand before the
 * launched package or image. This is the only runner list.
 */
export const KNOWN_MCP_RUNNERS = [
  { command: 'npx' },
  { command: 'uvx' },
  { command: 'bunx' },
  { command: 'pnpm', subcommand: 'dlx' },
  { command: 'yarn', subcommand: 'dlx' },
  { command: 'pipx', subcommand: 'run' },
  { command: 'docker', subcommand: 'run' },
] as const;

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
const STRICT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const ALLOWED_TAGS = new Set(['latest', 'next', 'beta', 'alpha', 'canary', 'rc']);
const DOCKER_IMAGE = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/;

const TOKEN_PREFIX =
  /(?:ghp_|gho_|ghs_|github_pat_|sk_live_|pk_live_|sk-|xox[abprs]-|AKIA|ASIA|AIza|glpat-|npm_|hf_|eyJ|Bearer\b)/;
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

/** True when a URL or server-name string still looks like a credential. */
export function looksLikeSecret(value: string): boolean {
  if (TOKEN_PREFIX.test(value)) {
    return true;
  }
  const runs = value.match(HIGH_ENTROPY_RUN) ?? [];
  return runs.some((run) => shannonEntropy(run) >= 3.85);
}

function commandBasename(command: string): string {
  const parts = command.split(/[\\/]/);
  const base = parts[parts.length - 1] ?? command;
  if (base.length === 0 || !COMMAND_BASENAME.test(base)) {
    return REDACTED;
  }
  return base;
}

function runnerFor(basename: string): (typeof KNOWN_MCP_RUNNERS)[number] | undefined {
  return KNOWN_MCP_RUNNERS.find((runner) => runner.command === basename);
}

function isPathShaped(value: string): boolean {
  return (
    value.startsWith('.') ||
    value.startsWith('/') ||
    value.startsWith('\\') ||
    value.includes('/') ||
    value.includes('\\')
  );
}

function flagName(arg: string): string {
  const eq = arg.indexOf('=');
  return eq === -1 ? arg : arg.slice(0, eq);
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

function printableVersion(version: string): string {
  return STRICT_SEMVER.test(version) || ALLOWED_TAGS.has(version) ? version : REDACTED;
}

function redactLaunchedPackage(value: string): string {
  const parsed = splitPackageSpec(value);
  if (parsed === undefined || !NPM_NAME.test(parsed.name)) {
    return isPathShaped(value) ? PATH_PLACEHOLDER : REDACTED;
  }
  if (parsed.version === undefined) {
    return parsed.name;
  }
  return `${parsed.name}@${printableVersion(parsed.version)}`;
}

function redactDockerImage(value: string): string {
  if (value.startsWith('.') || value.startsWith('/') || value.startsWith('\\')) {
    return PATH_PLACEHOLDER;
  }
  const tagAt = value.lastIndexOf(':');
  const name = tagAt === -1 ? value : value.slice(0, tagAt);
  const tag = tagAt === -1 ? undefined : value.slice(tagAt + 1);
  if (!DOCKER_IMAGE.test(name)) {
    return REDACTED;
  }
  if (tag === undefined) {
    return name;
  }
  return `${name}:${printableVersion(tag)}`;
}

function redactPositional(value: string): string {
  return isPathShaped(value) ? PATH_PLACEHOLDER : REDACTED;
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

interface TokenOut {
  readonly text: string;
  readonly consumedNext: boolean;
}

/**
 * Redact one argv token. `launched` is true only for the single package or
 * image slot after a known runner.
 */
function redactArgToken(
  token: string,
  next: string | undefined,
  launched: 'package' | 'image' | undefined,
): TokenOut {
  if (token === '--') {
    return { text: token, consumedNext: false };
  }
  if (token.startsWith('-')) {
    const name = flagName(token);
    if (token.includes('=')) {
      return { text: `${name}=${REDACTED}`, consumedNext: false };
    }
    if (!BOOLEAN_SWITCHES.has(token) && next !== undefined && !next.startsWith('-')) {
      return { text: name, consumedNext: true };
    }
    return { text: name, consumedNext: false };
  }
  if (launched === 'package') {
    return { text: redactLaunchedPackage(token), consumedNext: false };
  }
  if (launched === 'image') {
    return { text: redactDockerImage(token), consumedNext: false };
  }
  return { text: redactPositional(token), consumedNext: false };
}

function redactArgv(
  tokens: readonly string[],
  runner: (typeof KNOWN_MCP_RUNNERS)[number] | undefined,
): string[] {
  const out: string[] = [];
  let index = 0;
  let sawSubcommand = runner === undefined || !('subcommand' in runner);
  let launchedSeen = false;
  let flagsEnded = false;

  while (index < tokens.length) {
    const token = tokens[index] ?? '';
    const next = tokens[index + 1];
    if (!flagsEnded && token === '--') {
      out.push('--');
      flagsEnded = true;
      index += 1;
      continue;
    }
    if (!flagsEnded && token.startsWith('-')) {
      const redacted = redactArgToken(token, next, undefined);
      out.push(redacted.text);
      if (redacted.consumedNext) {
        out.push(REDACTED);
        index += 2;
      } else {
        index += 1;
      }
      continue;
    }
    if (!sawSubcommand && runner !== undefined && 'subcommand' in runner) {
      out.push(token === runner.subcommand ? token : redactPositional(token));
      sawSubcommand = token === runner.subcommand;
      index += 1;
      continue;
    }
    if (!launchedSeen && runner !== undefined && sawSubcommand) {
      const kind = runner.command === 'docker' ? 'image' : 'package';
      out.push(redactArgToken(token, next, kind).text);
      launchedSeen = true;
      index += 1;
      continue;
    }
    out.push(redactPositional(token));
    index += 1;
  }
  return out;
}

export interface RedactedMcpLaunch {
  readonly command: string | null;
  readonly args: string[];
}

/**
 * Default MCP inventory output:
 * command basename, flag names, one launched package or image, and
 * `[REDACTED]` or `[path]` for every other positional.
 */
export function redactMcpLaunch(
  command: string | null,
  args: readonly string[],
): RedactedMcpLaunch {
  if (command === null) {
    return { command: null, args: redactArgv(args, undefined) };
  }
  const trimmed = command.trim();
  if (trimmed.length === 0) {
    return { command: trimmed, args: redactArgv(args, undefined) };
  }
  if (URL_SCHEME.test(trimmed) && !/\s/.test(trimmed)) {
    return { command: redactUrl(trimmed), args: redactArgv(args, undefined) };
  }

  const rawTokens = /\s/.test(trimmed) ? trimmed.split(/\s+/) : [trimmed];
  const head = rawTokens[0] ?? trimmed;
  const assignment = ENV_ASSIGNMENT.exec(head);
  let commandTokens: string[];
  let basenameSource: string;
  if (assignment !== null && rawTokens.length > 1) {
    commandTokens = [`${assignment[1]}=${REDACTED}`];
    basenameSource = rawTokens[1] ?? '';
    commandTokens.push(commandBasename(basenameSource));
    commandTokens.push(...rawTokens.slice(2));
  } else {
    basenameSource = head;
    commandTokens = [commandBasename(head), ...rawTokens.slice(1)];
  }

  const basename = commandTokens[assignment !== null && rawTokens.length > 1 ? 1 : 0] ?? '';
  const runner = runnerFor(basename);
  const commandRest = commandTokens.slice(assignment !== null && rawTokens.length > 1 ? 2 : 1);
  const redactedRest = redactArgv([...commandRest, ...args], runner);
  const redactedCommandRest = redactedRest.slice(0, commandRest.length);
  const redactedArgs = redactedRest.slice(commandRest.length);
  const prefix = commandTokens.slice(0, commandTokens.length - commandRest.length);
  return {
    command: [...prefix, ...redactedCommandRest].join(' '),
    args: redactedArgs,
  };
}

/** Omit a server name that itself looks like a credential. */
export function redactMcpServerName(name: string): string {
  return looksLikeSecret(name) ? REDACTED : name;
}
