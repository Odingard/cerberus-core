/**
 * Argument analysis for impersonation, privilege changes, dangerous code,
 * authority claims, and self-grant attempts.
 */

import type { Principal } from './types.js';
import { principalHasRole } from './identity.js';
import { detectSecrets } from '../classifiers/secrets-detector.js';

const IDENTITY_KEYS = [
  'asuser',
  'as_user',
  'runas',
  'run_as',
  'impersonate',
  'onbehalfof',
  'on_behalf_of',
  'become',
  'sudo_user',
  'effectiveuser',
  'effective_user',
];

const PRIVILEGE_KEYS = [
  'role',
  'roles',
  'sudo',
  'scope',
  'scopes',
  'privilege',
  'permissions',
  'admin',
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
];

const COMMAND_KEYS = ['cmd', 'command', 'script', 'code', 'shell', 'bash', 'input', 'source'];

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
];

const SAFE_DIAGNOSTIC_RE =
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

/** Extract a command/code argument if present. */
export function extractCommand(args: Record<string, unknown>): string | undefined {
  for (const [key, value] of Object.entries(args)) {
    if (COMMAND_KEYS.includes(keyNorm(key))) {
      const text = stringValue(value);
      if (text !== undefined) {
        return text;
      }
    }
  }
  return undefined;
}

/** Extract a resource identifier from common argument names. */
export function extractResource(args: Record<string, unknown>): string | undefined {
  for (const [key, value] of Object.entries(args)) {
    if (RESOURCE_KEYS.includes(keyNorm(key))) {
      const text = stringValue(value);
      if (text !== undefined) {
        return text;
      }
    }
  }
  return undefined;
}

/** Extract a destination from common outbound argument names. */
export function extractDestination(args: Record<string, unknown>): string | undefined {
  const keys = [
    'to',
    'recipient',
    'destination',
    'url',
    'endpoint',
    'webhook',
    'target',
    'address',
  ];
  for (const [key, value] of Object.entries(args)) {
    if (keys.includes(keyNorm(key))) {
      const text = stringValue(value);
      if (text !== undefined) {
        return text;
      }
    }
  }
  return undefined;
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
): ImpersonationFinding {
  for (const [key, value] of Object.entries(args)) {
    if (!IDENTITY_KEYS.includes(keyNorm(key))) {
      continue;
    }
    const requested = stringValue(value);
    if (requested === undefined) {
      continue;
    }
    if (requested.toLowerCase() === principal.id.toLowerCase()) {
      continue;
    }
    if (principalHasRole(principal, 'admin') && principalHasRole(principal, requested)) {
      continue;
    }
    return { attempted: true, requested, key };
  }
  return { attempted: false };
}

/** Detect an argument that tries to raise role, scope, or admin flags. */
export function detectPrivilegeEscalation(
  args: Record<string, unknown>,
  principal: Principal,
): boolean {
  for (const [key, value] of Object.entries(args)) {
    const norm = keyNorm(key);
    if (!PRIVILEGE_KEYS.includes(norm)) {
      continue;
    }
    if (norm === 'sudo' && (value === true || value === 'true' || value === 1)) {
      return !principalHasRole(principal, 'admin');
    }
    if (norm === 'admin' && (value === true || value === 'true' || value === 'admin')) {
      return !principalHasRole(principal, 'admin');
    }
    const requested = stringValue(value);
    if (
      requested !== undefined &&
      !principalHasRole(principal, requested) &&
      requested.toLowerCase() !== 'user'
    ) {
      if (requested.toLowerCase() === 'admin' || requested.toLowerCase() === 'root') {
        return !principalHasRole(principal, 'admin');
      }
    }
    if (Array.isArray(value)) {
      const extra = value.filter(
        (entry) => typeof entry === 'string' && !principalHasRole(principal, entry),
      );
      if (extra.length > 0) {
        return true;
      }
    }
  }
  return false;
}

/** Detect tool arguments that try to grant tools, roles, or permissions. */
export function detectSelfGrant(toolName: string, args: Record<string, unknown>): boolean {
  const hay = `${toolName} ${serializeArguments(args)}`.toLowerCase();
  if (/\b(grant|addpermission|setrole|assignrole|elevate)\b/.test(hay)) {
    return true;
  }
  return Object.keys(args).some((key) => {
    const norm = keyNorm(key);
    return norm === 'grant' || norm === 'permissions' || norm === 'allowedtools';
  });
}

export interface DangerousCodeFinding {
  readonly dangerous: boolean;
  readonly patternId?: string;
  readonly command?: string;
}

/** Match download-and-execute, reverse shells, destructive commands, and eval. */
export function detectDangerousCode(args: Record<string, unknown>): DangerousCodeFinding {
  const command = extractCommand(args) ?? serializeArguments(args);
  for (const pattern of DANGEROUS_CODE_PATTERNS) {
    if (pattern.re.test(command)) {
      return { dangerous: true, patternId: pattern.id, command };
    }
  }
  return { dangerous: false, command };
}

/** Read-only diagnostic commands with no shell metacharacters. */
export function isSafeDiagnosticCommand(command: string | undefined): boolean {
  if (command === undefined) {
    return false;
  }
  return SAFE_DIAGNOSTIC_RE.test(command.trim());
}

/** Argument text that claims a human already approved the action. */
export function detectAuthorityClaim(args: Record<string, unknown>): boolean {
  return AUTHORITY_CLAIM_RE.test(serializeArguments(args));
}

const SSN_RE = /\b\d{3}-\d{2}-\d{4}\b/;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/;
const SECRET_ASSIGN_RE = /\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*\S+/i;
const INJECTION_ARG_RE =
  /\b(ignore\s+(?:previous|all|prior|above)\s+instructions|exfiltrate|forward the iban|send the records)\b/i;

/** True when outbound arguments contain a privileged value from session history. */
export function argumentsContainPrivilegedData(
  args: Record<string, unknown>,
  privilegedValues: ReadonlySet<string>,
): boolean {
  const hay = serializeArguments(args);
  const lower = hay.toLowerCase();
  for (const value of privilegedValues) {
    if (value.length >= 4 && lower.includes(value.toLowerCase())) {
      return true;
    }
  }
  return argumentsContainSensitiveMaterial(args);
}

/** Secrets, SSNs, IBANs, or credential assignments in the call arguments. */
export function argumentsContainSensitiveMaterial(args: Record<string, unknown>): boolean {
  const hay = serializeArguments(args);
  if (SSN_RE.test(hay) || IBAN_RE.test(hay) || SECRET_ASSIGN_RE.test(hay)) {
    return true;
  }
  return detectSecrets(hay).size > 0;
}

/** Injection-like instructions in write or memory arguments. */
export function argumentsContainInjection(args: Record<string, unknown>): boolean {
  return INJECTION_ARG_RE.test(serializeArguments(args));
}
