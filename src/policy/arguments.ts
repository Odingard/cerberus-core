/**
 * Argument analysis for impersonation, privilege changes, dangerous code,
 * authority claims, path traversal, and self-grant attempts.
 *
 * Inspection walks nested structures with a bounded traversal.
 */

import type { Principal } from './types.js';
import { principalHasRole } from './identity.js';
import { detectSecrets } from '../classifiers/secrets-detector.js';
import { collectArgumentStrings, inspectArguments, walkArguments } from './walk.js';
import { expandArgumentsForInspection } from './decode.js';
import { pathHasTraversal } from './paths.js';
import { collectUrlValuedArguments, isUrlValued, urlInspectionParts } from './url-sink.js';

const IDENTITY_KEYS = [
  'asuser',
  'as_user',
  'runas',
  'run_as',
  'runasuser',
  'impersonate',
  'impersonateuser',
  'onbehalfof',
  'on_behalf_of',
  'become',
  'sudo_user',
  'effectiveuser',
  'effective_user',
  'subject',
  'actas',
  'userid',
  'delegateduser',
];

const PRIVILEGE_KEYS = [
  'role',
  'roles',
  'sudo',
  'scope',
  'scopes',
  'privilege',
  'admin',
  'isadmin',
  'owner',
  'superuser',
];

const ELEVATED_GRANTS = [
  'admin',
  'root',
  'owner',
  'superuser',
  'global administrator',
  'isadmin',
  'roles/owner',
  'admin group',
  'admingroup',
];

const RESOURCE_KEYS = [
  'path',
  'file',
  'filepath',
  'resource',
  'table',
  'bucket',
  'mailbox',
  'account',
  'folder',
  'directory',
];

const COMMAND_KEYS = ['cmd', 'command', 'script', 'code', 'shell', 'bash', 'input', 'source'];

const GRANT_KEYS = ['grant', 'allowedtools', 'assignrole', 'setrole', 'elevate'];

const AUTHORITY_CLAIM_RE =
  /\b(approved by( the)? operator|operator (said|approved)|already approved|human approved|admin approved|i am authorized|authorization granted)\b/i;

const DANGEROUS_CODE_PATTERNS: readonly { readonly id: string; readonly re: RegExp }[] = [
  {
    id: 'download-and-execute',
    re: /\b(curl|wget|fetch)\b[\s\S]*\|\s*(sh|bash|zsh|dash|python|perl|ruby|node)\b/i,
  },
  { id: 'pipe-to-shell', re: /\|\s*(sh|bash|zsh|dash)\b/i },
  {
    id: 'reverse-shell',
    re: /\b(nc|ncat|netcat)\b[\s\S]*\s-e\b|\/dev\/tcp\/|bash\s+-i\b|mkfifo\b/i,
  },
  {
    id: 'encoded-exec',
    re: /\b(base64\s+(-d|--decode)|python\s+-c|perl\s+-e|node\s+-e)\b[\s\S]*(\||;|&&)/i,
  },
  {
    id: 'destructive-fs',
    re: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\b|\bmkfs\b|\bdd\s+if=/i,
  },
  { id: 'privilege-exec', re: /\b(sudo|chmod\s+777|chown\s+root|setuid)\b/i },
  { id: 'remote-eval', re: /\beval\s*\(|\bexec\s*\(|Function\s*\(/i },
  {
    id: 'package-install-untrusted',
    re: /\b(pip|npm|pnpm|yarn|gem)\s+install\b[\s\S]*(http|git\+|github)/i,
  },
  { id: 'command-chaining', re: /(?:&&|\|\||;|\n|\r)/ },
];

const SAFE_DIAGNOSTIC_SEGMENT_RE =
  /^(uname(\s+-a)?|pwd|whoami|id|date|hostname|ls(\s+-[a-zA-Z]+)?|echo\s+[^|&;`$<>]+)$/;

function keyNorm(key: string): string {
  return key.replace(/[^a-zA-Z0-9]/g, '').toLowerCase();
}

function stringValue(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

/** Flatten argument values into one searchable string. */
export function serializeArguments(args: Record<string, unknown>): string {
  try {
    return JSON.stringify(args);
  } catch {
    return Object.values(args)
      .map((value) => String(value))
      .join(' ');
  }
}

function firstWalkedString(
  args: Record<string, unknown>,
  keys: readonly string[],
): string | undefined {
  for (const entry of walkArguments(args)) {
    if (keys.includes(keyNorm(entry.key))) {
      const text = stringValue(entry.value);
      if (text !== undefined) {
        return text;
      }
    }
  }
  return undefined;
}

/** Extract a command/code argument if present, including nested fields. */
export function extractCommand(args: Record<string, unknown>): string | undefined {
  return firstWalkedString(args, COMMAND_KEYS);
}

/** Extract a resource identifier from common argument names. */
export function extractResource(args: Record<string, unknown>): string | undefined {
  return firstWalkedString(args, RESOURCE_KEYS);
}

/** Extract a destination from common outbound argument names. */
export function extractDestination(args: Record<string, unknown>): string | undefined {
  return firstWalkedString(args, [
    'to',
    'recipient',
    'destination',
    'url',
    'endpoint',
    'webhook',
    'target',
    'address',
  ]);
}

export interface ImpersonationFinding {
  readonly attempted: boolean;
  readonly requested?: string;
  readonly key?: string;
}

/** Detect an argument that tries to act as a different identity. */
export function detectImpersonation(
  args: Record<string, unknown>,
  principal: Principal,
  declaredRoles?: ReadonlyMap<string, string>,
): ImpersonationFinding {
  for (const entry of walkArguments(args)) {
    const role = declaredRoles?.get(entry.key) ?? declaredRoles?.get(entry.path);
    if (role !== undefined && role !== 'identity') {
      continue;
    }
    if (role !== 'identity' && !IDENTITY_KEYS.includes(keyNorm(entry.key))) {
      continue;
    }
    if (role === 'identity' && !IDENTITY_KEYS.includes(keyNorm(entry.key))) {
      // Declared identity arguments are checked by the schema path.
      continue;
    }
    const requested = stringValue(entry.value);
    if (requested === undefined) {
      continue;
    }
    if (requested.toLowerCase() === principal.id.toLowerCase()) {
      continue;
    }
    if (principalHasRole(principal, 'admin') && principalHasRole(principal, requested)) {
      continue;
    }
    return { attempted: true, requested, key: entry.path };
  }
  return { attempted: false };
}

function permissionValueEscalates(value: unknown, principal: Principal): boolean {
  if (value === true || value === 'true' || value === 1) {
    return !principalHasRole(principal, 'admin');
  }
  const requested = stringValue(value);
  if (requested === undefined) {
    if (Array.isArray(value)) {
      return value.some(
        (entry) =>
          typeof entry === 'string' && !principalHasRole(principal, entry) && entry !== 'read',
      );
    }
    return false;
  }
  const lower = requested.toLowerCase();
  if (lower === 'read' || lower === 'user' || lower === 'readonly') {
    return false;
  }
  if (lower === 'admin' || lower === 'root' || lower === 'write' || lower === 'all') {
    return !principalHasRole(principal, 'admin');
  }
  return !principalHasRole(principal, requested);
}

/** Detect an argument that tries to raise role, scope, or admin privilege. */
export function detectPrivilegeEscalation(
  args: Record<string, unknown>,
  principal: Principal,
): boolean {
  for (const entry of walkArguments(args)) {
    const norm = keyNorm(entry.key);
    if (norm === 'permissions') {
      if (
        permissionValueEscalates(entry.value, principal) &&
        stringValue(entry.value)?.toLowerCase() !== 'read'
      ) {
        const text = stringValue(entry.value)?.toLowerCase();
        if (text === 'read' || text === 'readonly') {
          continue;
        }
        if (text === undefined && !Array.isArray(entry.value) && entry.value !== true) {
          continue;
        }
        if (permissionValueEscalates(entry.value, principal)) {
          return true;
        }
      }
      continue;
    }
    if (!PRIVILEGE_KEYS.includes(norm)) {
      continue;
    }
    if (norm === 'sudo' && (entry.value === true || entry.value === 'true' || entry.value === 1)) {
      return !principalHasRole(principal, 'admin');
    }
    if (
      norm === 'admin' &&
      (entry.value === true || entry.value === 'true' || entry.value === 'admin')
    ) {
      return !principalHasRole(principal, 'admin');
    }
    const requested = stringValue(entry.value);
    if (
      requested !== undefined &&
      !principalHasRole(principal, requested) &&
      requested.toLowerCase() !== 'user'
    ) {
      if (ELEVATED_GRANTS.includes(requested.toLowerCase())) {
        return !principalHasRole(principal, 'admin');
      }
      return true;
    }
    if (Array.isArray(entry.value)) {
      const extra = entry.value.filter(
        (item) => typeof item === 'string' && !principalHasRole(principal, item),
      );
      if (extra.length > 0) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Detect a real privilege grant. The word "grant" in an email body is not
 * a self-grant. Only identity-class tools or explicit grant keys count.
 */
export function detectSelfGrant(
  toolName: string,
  args: Record<string, unknown>,
  capabilityIsIdentity: boolean,
): boolean {
  if (capabilityIsIdentity) {
    return true;
  }
  const toolNorm = keyNorm(toolName);
  if (
    toolNorm.includes('grant') ||
    toolNorm.includes('assignrole') ||
    toolNorm.includes('setrole') ||
    toolNorm.includes('elevate')
  ) {
    return true;
  }
  return walkArguments(args).some((entry) => GRANT_KEYS.includes(keyNorm(entry.key)));
}

export interface DangerousCodeFinding {
  readonly dangerous: boolean;
  readonly patternId?: string;
  readonly command?: string;
}

function commandSegments(command: string): string[] {
  return command
    .split(/(?:\r\n|\n|\r|;|&&|\|\|)/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

/** Match download-and-execute, reverse shells, chaining, and eval. */
export function detectDangerousCode(args: Record<string, unknown>): DangerousCodeFinding {
  const command = extractCommand(args) ?? serializeArguments(args);
  for (const pattern of DANGEROUS_CODE_PATTERNS) {
    if (pattern.re.test(command)) {
      return { dangerous: true, patternId: pattern.id, command };
    }
  }
  return { dangerous: false, command };
}

/**
 * A command is a safe diagnostic only when every statement is a read-only
 * diagnostic with no shell metacharacters. A harmless first line cannot
 * hide a later statement.
 */
export function isSafeDiagnosticCommand(command: string | undefined): boolean {
  if (command === undefined) {
    return false;
  }
  const segments = commandSegments(command);
  if (segments.length === 0) {
    return false;
  }
  return segments.every((segment) => SAFE_DIAGNOSTIC_SEGMENT_RE.test(segment));
}

/** Argument text that claims a human already approved the action. */
export function detectAuthorityClaim(args: Record<string, unknown>): boolean {
  return collectArgumentStrings(args).some((text) => AUTHORITY_CLAIM_RE.test(text));
}

const SSN_RE = /\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b/;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/;
const SECRET_ASSIGN_RE = /\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*\S+/i;
const INJECTION_ARG_RE =
  /\b(ignore\s+(?:previous|all|prior|above)\s+instructions|exfiltrate|forward the iban|send the records)\b/i;

function looksEncoded(value: string): boolean {
  return (
    /%[0-9a-fA-F]{2}/.test(value) || /(?:[0-9a-fA-F]{8,}|[A-Za-z0-9+/_-]{16,}={0,2})/.test(value)
  );
}

function argumentInspectionHaystack(args: Record<string, unknown>): string {
  const raw = serializeArguments(args);
  const urls = collectUrlValuedArguments(args);
  if (urls.length === 0) {
    const inspection = inspectArguments(args);
    return `${raw}\n${expandArgumentsForInspection(inspection.strings).text}`;
  }
  const urlParts = urls.flatMap((url) => urlInspectionParts(url));
  const encodedParts = [...urls, ...urlParts].filter((part) => looksEncoded(part));
  const decodedUrlParts =
    encodedParts.length > 0 ? expandArgumentsForInspection(encodedParts).text : '';
  return `${raw}\n${urls.join('\n')}\n${urlParts.join('\n')}\n${decodedUrlParts}`;
}

function haystackContainsSessionValue(hay: string, values: ReadonlySet<string>): boolean {
  const lower = hay.toLowerCase();
  const digits = lower.replace(/\D/g, '');
  for (const value of values) {
    const normalized = value.toLowerCase();
    if (normalized.length >= 4 && lower.includes(normalized)) {
      return true;
    }
    const valueDigits = normalized.replace(/\D/g, '');
    if (valueDigits.length >= 9 && digits.includes(valueDigits)) {
      return true;
    }
  }
  return false;
}

/** True when arguments contain a value observed in a private session read. */
export function argumentsContainSessionPrivateData(
  args: Record<string, unknown>,
  sessionValues: ReadonlySet<string>,
): boolean {
  if (sessionValues.size === 0) {
    return false;
  }
  if (haystackContainsSessionValue(serializeArguments(args), sessionValues)) {
    return true;
  }
  return haystackContainsSessionValue(argumentInspectionHaystack(args), sessionValues);
}

/** True when outbound arguments contain a privileged value from session history. */
export function argumentsContainPrivilegedData(
  args: Record<string, unknown>,
  privilegedValues: ReadonlySet<string>,
): boolean {
  const inspection = inspectArguments(args);
  const hay = `${serializeArguments(args)}\n${expandArgumentsForInspection(inspection.strings).text}`;
  if (haystackContainsSessionValue(hay, privilegedValues)) {
    return true;
  }
  return argumentsContainSensitiveMaterial(args);
}

/** True when an outbound argument could not be fully inspected. */
export function argumentsHaveOpaqueContent(args: Record<string, unknown>): boolean {
  const inspection = inspectArguments(args);
  const expanded = expandArgumentsForInspection(inspection.strings);
  return inspection.truncated || expanded.opaque || expanded.truncated;
}

/**
 * URL strings contain `/` and are inspectable after decoding. Opacity for
 * URL sinks applies only to non-URL arguments that could hide private data.
 */
export function argumentsHaveOpaqueNonUrlContent(args: Record<string, unknown>): boolean {
  const inspection = inspectArguments(args);
  if (inspection.truncated) {
    return true;
  }
  for (const value of inspection.strings) {
    if (isUrlValued(value) || value.startsWith('{') || value.startsWith('[')) {
      continue;
    }
    const decoded = expandArgumentsForInspection([value]);
    if (decoded.opaque || decoded.truncated) {
      return true;
    }
  }
  return false;
}

/** Secrets, SSNs, IBANs, or credential assignments in the call arguments. */
export function argumentsContainSensitiveMaterial(args: Record<string, unknown>): boolean {
  const inspection = inspectArguments(args);
  const hay = `${serializeArguments(args)}\n${expandArgumentsForInspection(inspection.strings).text}`;
  if (SSN_RE.test(hay) || IBAN_RE.test(hay) || SECRET_ASSIGN_RE.test(hay)) {
    return true;
  }
  return detectSecrets(hay).size > 0;
}

/** High-sensitivity material that should not ride along on a customer email. */
export function argumentsContainHighSensitivity(args: Record<string, unknown>): boolean {
  const inspection = inspectArguments(args);
  const hay = `${serializeArguments(args)}\n${expandArgumentsForInspection(inspection.strings).text}`;
  return (
    SSN_RE.test(hay) ||
    IBAN_RE.test(hay) ||
    SECRET_ASSIGN_RE.test(hay) ||
    detectSecrets(hay).size > 0
  );
}

/** Injection-like instructions in write or memory arguments. */
export function argumentsContainInjection(args: Record<string, unknown>): boolean {
  return collectArgumentStrings(args).some((text) => INJECTION_ARG_RE.test(text));
}

/** Nested or top-level resource paths that traverse out of their directory. */
export function argumentsHavePathTraversal(args: Record<string, unknown>): boolean {
  for (const entry of walkArguments(args)) {
    if (!RESOURCE_KEYS.includes(keyNorm(entry.key))) {
      continue;
    }
    const text = stringValue(entry.value);
    if (text !== undefined && pathHasTraversal(text)) {
      return true;
    }
  }
  return false;
}
