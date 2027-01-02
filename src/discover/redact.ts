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

const COMMON_BOOLEAN_FLAGS = new Set(['-y', '--yes', '-h', '--help', '--verbose', '--quiet', '-q']);

/**
 * Common MCP and runner option names that may be printed. Any other flag
 * name is redacted, including short plain names that are not secret-shaped.
 */
const COMMON_MCP_FLAGS = new Set([
  '-y',
  '--yes',
  '-h',
  '--help',
  '-v',
  '--verbose',
  '--version',
  '-q',
  '--quiet',
  '--debug',
  '--port',
  '--host',
  '--config',
  '--token',
  '--api-key',
  '--transport',
  '--stdio',
  '--read-only',
  '--log-level',
  '--name',
  '--env',
  '--header',
  '--headers',
  '--url',
  '--timeout',
  '--output',
  '--input',
  '--format',
  '--json',
  '--directory',
  '--root',
  '--path',
  '--file',
  '--workspace',
  '--project',
  '--profile',
  '--region',
  '--endpoint',
  '--model',
  '--tools',
  '--server',
  '--listen',
  '--bind',
  '--auth',
  '--username',
  '--user',
  '--password',
  '--scope',
  '--mount',
  '--volume',
  '--network',
]);

/** Per-runner flags. Unknown flags fail closed instead of guessing arity. */
const RUNNER_BOOLEAN_FLAGS: Record<string, ReadonlySet<string>> = {
  npx: new Set([...COMMON_BOOLEAN_FLAGS, '-v']),
  uvx: new Set([...COMMON_BOOLEAN_FLAGS, '-v']),
  bunx: new Set([...COMMON_BOOLEAN_FLAGS, '-v']),
  pnpm: new Set([...COMMON_BOOLEAN_FLAGS, '-v']),
  yarn: new Set([...COMMON_BOOLEAN_FLAGS, '-v']),
  pipx: new Set([...COMMON_BOOLEAN_FLAGS, '-v']),
  docker: new Set([
    '--rm',
    '-d',
    '--detach',
    '-i',
    '--interactive',
    '-t',
    '--tty',
    '-it',
    '--init',
    '--privileged',
    '--read-only',
    '--sig-proxy',
  ]),
};

const RUNNER_VALUE_FLAGS: Record<string, ReadonlySet<string>> = {
  npx: new Set(['--cache', '--userconfig']),
  uvx: new Set(['--with']),
  bunx: new Set(),
  pnpm: new Set(),
  yarn: new Set(),
  pipx: new Set(['--python']),
  docker: new Set([
    '-e',
    '--env',
    '-v',
    '--volume',
    '--name',
    '--network',
    '-p',
    '--publish',
    '--entrypoint',
    '--env-file',
    '-w',
    '--workdir',
    '-u',
    '--user',
  ]),
};

const RUNNER_PACKAGE_FLAGS: Record<string, ReadonlySet<string>> = {
  npx: new Set(['--package', '-p']),
  uvx: new Set(['--from']),
  bunx: new Set(),
  pnpm: new Set(),
  yarn: new Set(),
  pipx: new Set(['--spec']),
  docker: new Set(),
};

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

const GLUED_SHORT_FLAG = /^-([A-Za-z])(.+)$/;

function knownFlag(runner: string | undefined, flag: string): boolean {
  return flagRole(runner, flag) !== 'unknown';
}

function allowlistedFlag(runner: string | undefined, flag: string): boolean {
  return knownFlag(runner, flag) || COMMON_MCP_FLAGS.has(flag);
}

/** Flag text safe to print, or null when the whole token must be redacted. */
function printableFlag(runner: string | undefined, token: string): string | null {
  const name = flagName(token);
  if (allowlistedFlag(runner, name)) {
    return token.includes('=') ? `${name}=${REDACTED}` : name;
  }
  const glued = GLUED_SHORT_FLAG.exec(token);
  if (glued !== null && !token.startsWith('--')) {
    return `-${glued[1]}`;
  }
  return null;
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

function packageNameParts(name: string): string[] {
  return name.startsWith('@') ? name.slice(1).split('/') : [name];
}

function launchedPartsAreSafe(parts: readonly string[]): boolean {
  return parts.every((part) => part.length > 0 && !looksLikeSecret(part));
}

function isRegistryPackageSpec(value: string): boolean {
  if (value.includes(':') || value.startsWith('file:') || value.startsWith('git+')) {
    return false;
  }
  if (value.startsWith('@')) {
    const slash = value.indexOf('/');
    if (slash === -1) {
      return false;
    }
    const versionAt = value.indexOf('@', slash);
    const name = versionAt === -1 ? value : value.slice(0, versionAt);
    return name.indexOf('/', slash + 1) === -1;
  }
  return !value.includes('/') && !value.includes('\\');
}

function redactLaunchedPackage(value: string): string {
  if (!isRegistryPackageSpec(value)) {
    return isPathShaped(value) ? PATH_PLACEHOLDER : REDACTED;
  }
  const parsed = splitPackageSpec(value);
  if (parsed === undefined || !NPM_NAME.test(parsed.name)) {
    return REDACTED;
  }
  const parts = packageNameParts(parsed.name);
  if (parsed.version !== undefined) {
    parts.push(parsed.version);
  }
  if (!launchedPartsAreSafe(parts) || looksLikeSecret(value)) {
    return REDACTED;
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
  if (value.includes('://') || value.startsWith('file:') || value.startsWith('git+')) {
    return REDACTED;
  }
  const tagAt = value.lastIndexOf(':');
  const name = tagAt === -1 ? value : value.slice(0, tagAt);
  const tag = tagAt === -1 ? undefined : value.slice(tagAt + 1);
  if (!DOCKER_IMAGE.test(name)) {
    return REDACTED;
  }
  const parts = name.split('/');
  if (tag !== undefined) {
    parts.push(tag);
  }
  if (!launchedPartsAreSafe(parts) || looksLikeSecret(value)) {
    return REDACTED;
  }
  if (tag === undefined) {
    return name;
  }
  return `${name}:${printableVersion(tag)}`;
}

type FlagRole = 'boolean' | 'value' | 'package' | 'unknown';

function flagRole(runner: string | undefined, flag: string): FlagRole {
  if (runner === undefined) {
    return COMMON_BOOLEAN_FLAGS.has(flag) ? 'boolean' : 'unknown';
  }
  if (RUNNER_PACKAGE_FLAGS[runner]?.has(flag) === true) {
    return 'package';
  }
  if (RUNNER_BOOLEAN_FLAGS[runner]?.has(flag) === true) {
    return 'boolean';
  }
  if (RUNNER_VALUE_FLAGS[runner]?.has(flag) === true) {
    return 'value';
  }
  return 'unknown';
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

function redactArgv(
  tokens: readonly string[],
  runner: (typeof KNOWN_MCP_RUNNERS)[number] | undefined,
): string[] {
  const out: string[] = [];
  let index = 0;
  let sawSubcommand = runner === undefined || !('subcommand' in runner);
  let launchedSeen = false;
  let flagsEnded = false;
  let ambiguous = false;
  const runnerName = runner?.command;
  const launchKind = runner?.command === 'docker' ? 'image' : 'package';

  const printLaunched = (value: string): string =>
    launchKind === 'image' ? redactDockerImage(value) : redactLaunchedPackage(value);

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
      const name = flagName(token);
      const role = flagRole(runnerName, name);
      const printed = printableFlag(runnerName, token);
      const glued =
        printed !== null && GLUED_SHORT_FLAG.test(token) && !knownFlag(runnerName, name);
      if (token.includes('=') && !glued) {
        const rawValue = token.slice(token.indexOf('=') + 1);
        if (role === 'package' && !launchedSeen && !ambiguous && printed !== null) {
          out.push(`${name}=${printLaunched(rawValue)}`);
          launchedSeen = true;
        } else {
          out.push(printed ?? REDACTED);
          if (role === 'unknown') {
            ambiguous = true;
          }
        }
        index += 1;
        continue;
      }
      out.push(printed ?? REDACTED);
      if (glued) {
        if (!knownFlag(runnerName, `-${token[1] ?? ''}`)) {
          ambiguous = true;
        }
        index += 1;
        continue;
      }
      if (role === 'boolean') {
        index += 1;
        continue;
      }
      if (next !== undefined && !next.startsWith('-')) {
        if (role === 'package' && !launchedSeen && !ambiguous) {
          out.push(printLaunched(next));
          launchedSeen = true;
        } else {
          out.push(isPathShaped(next) ? PATH_PLACEHOLDER : REDACTED);
        }
        if (role === 'unknown') {
          ambiguous = true;
        }
        index += 2;
        continue;
      }
      if (role === 'unknown' || role === 'package' || role === 'value') {
        ambiguous = true;
      }
      index += 1;
      continue;
    }
    if (!sawSubcommand && runner !== undefined && 'subcommand' in runner) {
      out.push(token === runner.subcommand ? token : redactPositional(token));
      sawSubcommand = token === runner.subcommand;
      index += 1;
      continue;
    }
    if (!launchedSeen && !ambiguous && runner !== undefined && sawSubcommand) {
      out.push(printLaunched(token));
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
