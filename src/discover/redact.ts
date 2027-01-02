/** Redact secrets from MCP command arguments before they enter an inventory. */

const REDACTED = '[REDACTED]';

const SECRET_FLAGS = new Set(['--token', '--key', '--api-key', '--password', '--secret', '--auth']);

const SECRET_QUERY = /^(?:token|key|api[_-]?key|password|secret|auth|access[_-]?token)$/i;

const KNOWN_PREFIX = /^(?:ghp_|github_pat_|sk-|xox[abprs]-|AKIA|eyJ)/;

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

function looksLikeSecretValue(value: string): boolean {
  if (KNOWN_PREFIX.test(value)) {
    return true;
  }
  return value.length >= 24 && shannonEntropy(value) >= 4;
}

function redactUrl(value: string): string {
  try {
    const url = new URL(value);
    let changed = false;
    if (url.username !== '' || url.password !== '') {
      url.username = '';
      url.password = '';
      changed = true;
    }
    for (const key of [...url.searchParams.keys()]) {
      const current = url.searchParams.get(key) ?? '';
      if (SECRET_QUERY.test(key) || looksLikeSecretValue(current)) {
        url.searchParams.set(key, REDACTED);
        changed = true;
      }
    }
    return changed ? url.toString() : value;
  } catch {
    return value;
  }
}

function redactHeader(value: string): string {
  if (/^authorization\b/i.test(value)) {
    return `Authorization: ${REDACTED}`;
  }
  return looksLikeSecretValue(value) ? REDACTED : value;
}

/** Redact one MCP argument list. Flag names stay visible; secret values do not. */
export function redactMcpArgs(args: readonly string[]): string[] {
  const out: string[] = [];
  let redactNext = false;
  let headerNext = false;
  for (const arg of args) {
    if (redactNext) {
      out.push(REDACTED);
      redactNext = false;
      continue;
    }
    if (headerNext) {
      out.push(redactHeader(arg));
      headerNext = false;
      continue;
    }
    const flag = arg.toLowerCase();
    if (arg === '-H' || flag === '--header') {
      out.push(arg);
      headerNext = true;
      continue;
    }
    if (SECRET_FLAGS.has(flag)) {
      out.push(arg);
      redactNext = true;
      continue;
    }
    const eq = arg.indexOf('=');
    if (arg.startsWith('-') && eq > 0) {
      out.push(`${arg.slice(0, eq)}=${REDACTED}`);
      continue;
    }
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg)) {
      out.push(redactUrl(arg));
      continue;
    }
    out.push(looksLikeSecretValue(arg) ? REDACTED : arg);
  }
  return out;
}

export function redactMcpCommand(command: string | null): string | null {
  if (command === null) {
    return null;
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(command)) {
    return redactUrl(command);
  }
  return looksLikeSecretValue(command) ? REDACTED : command;
}
