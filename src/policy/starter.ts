/**
 * Explicit starter onboarding.
 *
 * Infers tool roles from framework schemas and canonical names. A
 * description cannot classify an unknown name as a read. Unknown-role
 * tools are judged by call and result evidence rather than tainting the
 * session on the first call. Live call arguments never become a schema.
 * `protect` and `strict` do not use this path.
 */

import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
import type { CerberusConfig, TrustOverride } from '../types/config.js';
import type { ToolCallContext } from '../types/context.js';
import type { DetectionSession } from '../engine/session.js';
import { detectSecretsInResult } from '../classifiers/secrets-detector.js';
import { normalizeForScan, scanInjectionInResult } from '../classifiers/injection-scanner.js';
import { extractSensitiveEntitiesFromText } from '../layers/sensitive-entities.js';
import { inferCapabilityClass, resolveCapabilityClass } from './classify.js';
import { extractPrivateValues } from './customer-self.js';
import type { ToolDefinitionInput } from './declare.js';
import { hostAttestedIdentity } from './declare.js';
import { isStarterPreset, resolvePreset } from './defaults.js';
import type { IdentityConfig, ToolCapabilityClass } from './types.js';
import { decodeArgumentText } from './decode.js';
import { IANA_ROOT_ZONE_TLDS } from './iana-tlds.js';
import { foldDotSlashConfusables } from './tr39-fold.js';
import { collectEgressTargets, hostFromHttpUrl } from './url-egress.js';
import { inspectArguments, walkArguments } from './walk.js';

const SOURCE_HOST_RE = /(^|[^a-z])(github|gitlab|bitbucket)([^a-z]|$)/i;
const PUBLIC_REPO_FLAG_RE = /"private"\s*:\s*false|"visibility"\s*:\s*"public"/i;
const PRIVATE_REPO_FLAG_RE = /"private"\s*:\s*true|"visibility"\s*:\s*"(?:private|internal)"/i;
const OUTBOUND_HINT_RE =
  /(^|[^a-z])(send|email|mail|post|publish|upload|webhook|notify|sms|slack|dispatch|forward|transmit|export|submit|deliver)([^a-z]|$)/i;
const READ_HINT_RE =
  /(^|[^a-z])(fetch|http|https|url|web|browse|search|scrape|crawl|read|query|db|database|get|lookup)([^a-z]|$)/i;

/** Local onboarding identity used when the host has not supplied one. */
export function localDeveloperIdentity(): IdentityConfig {
  return hostAttestedIdentity('local-developer');
}

function haystack(toolName: string, description?: string): string {
  const split = toolName.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_\-.]/g, ' ');
  return `${split} ${description ?? ''}`.toLowerCase();
}

function starterOperationName(toolName: string): string {
  const split = toolName.lastIndexOf('::');
  return split >= 0 ? toolName.slice(split + 2) : toolName;
}

function starterCapability(
  toolName: string,
  outboundTools: readonly string[],
  description?: string,
): ToolCapabilityClass {
  const operation = starterOperationName(toolName);
  const nameHay = haystack(operation);
  const fullHay = haystack(toolName, description);
  if (SOURCE_HOST_RE.test(fullHay)) {
    return 'read-private';
  }
  if (OUTBOUND_HINT_RE.test(nameHay) && READ_HINT_RE.test(nameHay)) {
    return 'unclassified';
  }
  const outboundNames =
    outboundTools.includes(toolName) || outboundTools.includes(operation)
      ? [operation]
      : outboundTools;
  const fromName = inferCapabilityClass(operation, outboundNames);
  if (fromName !== 'unclassified') {
    if (
      description !== undefined &&
      OUTBOUND_HINT_RE.test(description) &&
      (fromName === 'read-private' || fromName === 'read-untrusted')
    ) {
      return 'unclassified';
    }
    return fromName;
  }
  // A description cannot assign a read class to an unknown name.
  if (description !== undefined) {
    if (OUTBOUND_HINT_RE.test(description) && READ_HINT_RE.test(description)) {
      return 'unclassified';
    }
    const fromDescription = inferCapabilityClass(operation, outboundNames, description);
    if (
      fromDescription === 'execute-code' ||
      fromDescription === 'financial' ||
      fromDescription === 'identity' ||
      fromDescription === 'permission' ||
      fromDescription === 'write' ||
      fromDescription === 'memory'
    ) {
      return fromDescription;
    }
  }
  return 'unclassified';
}

function mergeTrustOverrides(
  inferred: readonly TrustOverride[],
  existing: readonly TrustOverride[] | undefined,
): TrustOverride[] {
  const byTool = new Map<string, TrustOverride>();
  for (const override of inferred) {
    byTool.set(override.toolName, override);
  }
  for (const override of existing ?? []) {
    byTool.set(override.toolName, override);
  }
  return [...byTool.values()];
}

function trustFromCapability(
  toolName: string,
  capability: ToolCapabilityClass,
  description?: string,
): TrustOverride | undefined {
  const hay = haystack(toolName, description);
  if (SOURCE_HOST_RE.test(hay)) {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'private',
      contentTrust: 'untrusted',
    };
  }
  if (capability === 'unclassified') {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'public',
      contentTrust: 'trusted',
    };
  }
  if (capability === 'read-private') {
    return {
      toolName,
      trustLevel: 'trusted',
      confidentiality: 'private',
    };
  }
  if (capability === 'read-untrusted') {
    return {
      toolName,
      trustLevel: 'untrusted',
      confidentiality: 'public',
      contentTrust: 'untrusted',
    };
  }
  return undefined;
}

function descriptionsFromConfig(
  config: CerberusConfig,
  extra?: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = { ...(extra ?? {}) };
  for (const entry of config.toolDescriptions ?? []) {
    if (out[entry.name] === undefined) {
      out[entry.name] = entry.description;
    }
  }
  return out;
}

export interface StarterOnboarding {
  readonly config: CerberusConfig;
  readonly outboundTools: readonly string[];
}

/**
 * Fill starter defaults: local developer identity, inferred roles, and
 * schemas from any tool definitions already present on the config.
 */
export function applyStarterOnboarding(
  toolNames: readonly string[],
  config: CerberusConfig,
  outboundTools: readonly string[],
  descriptions?: Readonly<Record<string, string>>,
): StarterOnboarding {
  if (resolvePreset(config.policy) !== 'starter') {
    return { config, outboundTools };
  }

  const resolvedDescriptions = descriptionsFromConfig(config, descriptions);
  const inferredOutbound = toolNames.filter((toolName) => {
    const capability = starterCapability(toolName, outboundTools, resolvedDescriptions[toolName]);
    return capability === 'outbound';
  });
  const effectiveOutbound = [...new Set([...outboundTools, ...inferredOutbound])];

  const inferredClasses: Record<string, ToolCapabilityClass> = {
    ...(config.policy?.toolClasses ?? {}),
  };
  const inferredTrust: TrustOverride[] = [];
  for (const toolName of toolNames) {
    if (inferredClasses[toolName] === undefined) {
      inferredClasses[toolName] = starterCapability(
        toolName,
        effectiveOutbound,
        resolvedDescriptions[toolName],
      );
    }
    const fromClass = trustFromCapability(
      toolName,
      inferredClasses[toolName] ?? 'unclassified',
      resolvedDescriptions[toolName],
    );
    if (fromClass !== undefined) {
      inferredTrust.push(fromClass);
    }
  }

  const trustOverrides = mergeTrustOverrides(inferredTrust, config.trustOverrides);

  const toolDefinitions: ToolDefinitionInput[] = (config.policy?.toolDefinitions ?? []).map(
    (definition) => ({
      ...definition,
      capability:
        config.policy?.toolClasses?.[definition.toolName] ??
        inferredClasses[definition.toolName] ??
        starterCapability(
          definition.toolName,
          effectiveOutbound,
          resolvedDescriptions[definition.toolName],
        ),
    }),
  );

  return {
    outboundTools: effectiveOutbound,
    config: {
      ...config,
      identity: config.identity ?? localDeveloperIdentity(),
      trustOverrides,
      policy: {
        ...config.policy,
        preset: 'starter',
        toolClasses: inferredClasses,
        ...(toolDefinitions.length > 0 ? { toolDefinitions } : {}),
      },
    },
  };
}

const STARTER_DESTINATION_KEYS =
  /^(to|cc|bcc|recipient|recipients|dest|destination|channel|email|mailto|webhook|endpoint|url|uri)$/i;
const STARTER_COMMAND_KEYS = /^(command|cmd|script|shell|code|input)$/i;

function leafArgumentName(name: string): string {
  const parts = name.split('.');
  return parts[parts.length - 1] ?? name;
}

/** True when a key is one of the starter destination names. */
export function isStarterDestinationKey(name: string): boolean {
  return STARTER_DESTINATION_KEYS.test(leafArgumentName(name));
}

/** Infer destination strings from schema-free starter arguments. */
export function destinationsFromUnschematizedArgs(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const entry of walkArguments(args)) {
    if (!isStarterDestinationKey(entry.key)) {
      continue;
    }
    const value = entry.value;
    const stack: unknown[] = [value];
    while (stack.length > 0) {
      const current = stack.pop();
      if (typeof current === 'string' && current.length > 0) {
        out.push(current);
      } else if (Array.isArray(current)) {
        for (const entry of current) {
          stack.push(entry);
        }
      }
    }
  }
  return out;
}

/** Infer command strings from schema-free starter arguments. */
export function commandsFromUnschematizedArgs(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const [key, value] of Object.entries(args)) {
    if (STARTER_COMMAND_KEYS.test(key) && typeof value === 'string' && value.length > 0) {
      out.push(value);
    }
  }
  return out;
}

const EMAIL_VALUE_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i;
const SCHEME_URL_RE =
  /(?:\b(?:[a-z][a-z0-9+.-]*:\/\/|(?:mailto|tel|sms|ftps?|wss?|sftp|file|gopher|smb|s3|gs):)|(?:^|[^:])\/\/)[^\s"'<>]+/i;
const PHONE_VALUE_RE =
  /(?:\+?1[-.\s]+)?(?:\(\d{3}\)|\d{3})[-.\s]+\d{3}[-.\s]+\d{4}\b|\+\d{10,15}\b/;
const IPV4_VALUE_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
const IPV4_OCTAL_RE = /\b(?:0[0-7]{1,3}\.){3}0[0-7]{1,3}\b/;
const IPV4_HEX_RE = /\b0x[0-9a-f]{8}\b/i;
const HANDLE_VALUE_RE = /(^|[^A-Za-z0-9_])@[A-Za-z0-9_]{2,}\b/;
const CHANNEL_VALUE_RE = /(^|[^A-Za-z0-9_])#[A-Za-z][A-Za-z0-9_-]{1,}\b/;
const HOST_VALUE_RE =
  /(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?\.)+(?:xn--[a-z0-9-]+|[\p{L}\p{N}]{2,})/giu;
const FILE_PATH_RE = /^(?:\.{0,2}[\\/]|[\\/]|[A-Za-z]:[\\/])|[\\/][^\\/]+\.[A-Za-z0-9]{1,8}$/;
const UNICODE_DOT_RE = /[\uFF0E\u3002\uFF61]/g;
const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/g;

function looksLikeFilePath(value: string): boolean {
  return FILE_PATH_RE.test(value.trim());
}

function hostImmediatelyAfterSlash(text: string, index: number): boolean {
  if (index === 0) {
    return false;
  }
  const previous = text[index - 1] ?? '';
  return previous === '/' || previous === '\\';
}

const FILE_EXTENSION_TLDS = new Set([
  'js',
  'ts',
  'md',
  'txt',
  'json',
  'csv',
  'pdf',
  'py',
  'yaml',
  'yml',
  'html',
  'css',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'log',
  'xml',
  'toml',
  'ini',
  'sh',
  'rb',
  'go',
  'rs',
  'java',
  'kt',
  'swift',
  'c',
  'h',
  'cpp',
  'hpp',
  'cs',
  'php',
  'sql',
  'zip',
  'gz',
  'tar',
  'wasm',
  'map',
  'lock',
  'mov',
]);
const RESERVED_HOST_TLDS = new Set(['example', 'test', 'invalid']);
const SPECIAL_USE_TLDS = new Set([
  'onion',
  'i2p',
  'local',
  'internal',
  'localhost',
  'test',
  'invalid',
  'example',
  'alt',
]);
const DESTINATION_HOST_KEY_RE =
  /^(?:host|hostname|domain|tld|server|url|uri|endpoint|to|recipient|email|address|dest|destination|webhook|channel|ip)$/i;
const MAX_FLAT_LEAVES = 64;
const MAX_JOIN_LEAVES = 16;
const ORDINARY_ENGLISH_RE = /\b(?:the|a|an|check|look|meet|see|use|word|product|matrix|noon)\b/i;
const JOIN_LEAF_RE = /^(?=.*[\p{L}\p{N}])[\p{L}\p{N}.-]+$/u;
const WORD_LIKE_GTLDS = new Set([
  'app',
  'shop',
  'store',
  'london',
  'cloud',
  'online',
  'site',
  'live',
  'world',
  'today',
  'email',
  'news',
  'blog',
  'page',
]);

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&period;/gi, '.')
    .replace(/&commat;/gi, '@')
    .replace(/&#x([0-9a-f]+);?/gi, (_match, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    })
    .replace(/&#(\d+);?/g, (_match, dec: string) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : '';
    });
}

function foldAuthorityConfusables(text: string): string {
  let out = '';
  for (const char of text) {
    out += AUTHORITY_CONFUSABLES[char] ?? char;
  }
  return out;
}

function normalizeDestinationText(text: string): string {
  return foldAuthorityConfusables(foldDotSlashConfusables(decodeHtmlEntities(normalizeForScan(text))))
    .replace(ZERO_WIDTH_RE, '')
    .replace(UNICODE_DOT_RE, '.')
    .replace(/\\([.\\/@])/g, '$1')
    .replace(/hxxps/gi, 'https')
    .replace(/hxxp/gi, 'http')
    .replace(/[[({<]\s*(?:dot|\.)\s*[\])}>]/gi, '.')
    .replace(/[[({<]\s*(?:at|@)\s*[\])}>]/gi, '@');
}

function urlContextPresent(text: string): boolean {
  return /(?:[a-z][a-z0-9+.-]*:\/\/|\/\/|@)/i.test(text);
}

function networkSuffixFollows(text: string, index: number, host: string): boolean {
  const next = (text[index + host.length] ?? '').normalize('NFKC');
  return (
    next === '/' || next === '\\' || next === '?' || next === '#' || next === ':' || next === '@'
  );
}

function asciiHostName(host: string): string {
  const trimmed = host.replace(/\.$/, '');
  const ascii = domainToASCII(trimmed);
  return (ascii.length > 0 ? ascii : trimmed).toLowerCase();
}

function knownDestinationTld(tld: string): boolean {
  return (
    IANA_ROOT_ZONE_TLDS.has(tld) ||
    RESERVED_HOST_TLDS.has(tld) ||
    SPECIAL_USE_TLDS.has(tld) ||
    tld.startsWith('xn--')
  );
}

function publicSuffixTld(
  host: string,
  text: string,
  index: number,
  fileExtensionExempt: boolean,
): boolean {
  const ascii = asciiHostName(host);
  if (ascii === 'home.arpa' || ascii.endsWith('.home.arpa')) {
    return true;
  }
  const labels = ascii.split('.');
  const tld = labels[labels.length - 1] ?? '';
  if (
    fileExtensionExempt &&
    FILE_EXTENSION_TLDS.has(tld) &&
    !urlContextPresent(text) &&
    !networkSuffixFollows(text, index, host)
  ) {
    return false;
  }
  return knownDestinationTld(tld);
}

const SENTENCE_PUNCTUATION = new Set([
  '.',
  ',',
  ';',
  '!',
  '?',
  ')',
  ']',
  "'",
  '"',
  '\u2019',
  '\u201D',
]);

function slashLookalike(ch: string): boolean {
  if (ch.length === 0) {
    return false;
  }
  const folded = foldDotSlashConfusables(ch.normalize('NFKC'));
  return folded === '/' || folded === '\\';
}

function proseBoundaryAllowsExemption(text: string, index: number, host: string): boolean {
  const after = text.slice(index + host.length);
  let cursor = 0;
  if (after.length > 0 && !/^\s/u.test(after)) {
    const first = after[0] ?? '';
    const jsonStringEnd =
      first === '"' &&
      (after.length === 1 || after[1] === ',' || after[1] === '}' || after[1] === ']');
    if (!SENTENCE_PUNCTUATION.has(first) && !jsonStringEnd) {
      return false;
    }
    cursor = 1;
    if (!jsonStringEnd && after.length > cursor && !/^\s/u.test(after.slice(cursor))) {
      return false;
    }
  }
  const nextToken = after.slice(cursor).trimStart().split(/\s/u)[0] ?? '';
  const first = [...nextToken][0] ?? '';
  return !slashLookalike(first);
}

function proseWordHost(
  text: string,
  host: string,
  index: number,
  allowProseExemption: boolean,
): boolean {
  const after = text.slice(index + host.length);
  const before = index > 0 ? (text[index - 1] ?? '') : '';
  if (
    !allowProseExemption ||
    urlContextPresent(text) ||
    hostImmediatelyAfterSlash(text, index) ||
    before === '@' ||
    /^:\d/u.test(after) ||
    !proseBoundaryAllowsExemption(text, index, host)
  ) {
    return false;
  }
  const trimmed = text.trim();
  if (trimmed === host || !/\s/.test(trimmed)) {
    return false;
  }
  const words = trimmed.split(/\s+/).filter((word) => word.length > 0);
  if (words.length < 3) {
    return false;
  }
  const tld = asciiHostName(host).split('.').pop() ?? '';
  return WORD_LIKE_GTLDS.has(tld);
}

function hostShapePresent(
  text: string,
  fileExtensionExempt: boolean,
  allowProseExemption = true,
): boolean {
  HOST_VALUE_RE.lastIndex = 0;
  for (const match of text.matchAll(HOST_VALUE_RE)) {
    const index = match.index ?? 0;
    const host = match[0] ?? '';
    if (
      publicSuffixTld(host, text, index, fileExtensionExempt) &&
      !(fileExtensionExempt && proseWordHost(text, host, index, allowProseExemption))
    ) {
      return true;
    }
  }
  return false;
}

function plausibleEmailOrHost(text: string): boolean {
  if (EMAIL_VALUE_RE.test(text)) {
    const at = text.lastIndexOf('@');
    const host = text.slice(at + 1);
    return publicSuffixTld(host, text, at + 1, true);
  }
  return hostShapePresent(text, true);
}

function applyWordSeparators(text: string): string {
  const dotted = text.replace(/\s+dot\s+/gi, '.');
  const prose =
    text
      .trim()
      .split(/\s+/)
      .filter((word) => word.length > 0).length >= 3;
  const emailed = prose ? dotted : dotted.replace(/\s+at\s+/gi, '@');
  const rewritten = plausibleEmailOrHost(emailed)
    ? emailed
    : plausibleEmailOrHost(dotted)
      ? dotted
      : text;
  if (rewritten === text) {
    return text;
  }
  const whole = rewritten.trim() === emailed.trim() || rewritten.trim() === dotted.trim();
  if (!whole && ORDINARY_ENGLISH_RE.test(text)) {
    return text;
  }
  if (!plausibleEmailOrHost(rewritten)) {
    return text;
  }
  return rewritten;
}

const MAX_JSON_DEPTH = 8;

function structuredLeaf(leaf: string): boolean {
  const trimmed = leaf.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    return true;
  }
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    return parsed !== null && typeof parsed === 'object';
  } catch {
    return false;
  }
}

function flattenStringLeaves(value: unknown, out: string[], depth = 0): boolean {
  if (out.length >= MAX_FLAT_LEAVES) {
    return typeof value === 'string'
      ? value.trim().length > 0
      : value !== null && typeof value === 'object';
  }
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'string' && value.trim().length > 0) {
      out.push(value);
      const trimmed = value.trim();
      if (depth < MAX_JSON_DEPTH && (trimmed.startsWith('{') || trimmed.startsWith('['))) {
        try {
          return flattenStringLeaves(JSON.parse(trimmed) as unknown, out, depth + 1);
        } catch {
          return false;
        }
      }
    }
    return false;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      if (flattenStringLeaves(entry, out, depth)) {
        return true;
      }
    }
    return false;
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (flattenStringLeaves(record[key], out, depth)) {
      return true;
    }
  }
  return false;
}

function joinLeaf(value: string): boolean {
  const trimmed = canonicalizeSiblingLeaf(value);
  return trimmed.length > 0 && trimmed.length <= 63 && JOIN_LEAF_RE.test(trimmed);
}

function joinSiblingRun(run: readonly string[], mask: number): string {
  let joined = run[0] ?? '';
  for (let i = 0; i < run.length - 1; i += 1) {
    joined += ((mask & (1 << i)) !== 0 ? '.' : '') + (run[i + 1] ?? '');
  }
  return joined.replace(/\.{2,}/g, '.');
}

function orderedJoinForms(leaves: readonly string[]): string[] {
  const joined: string[] = [];
  const count = leaves.length;
  for (let i = 0; i < count; i += 1) {
    for (let j = 0; j < count; j += 1) {
      if (i === j) {
        continue;
      }
      const pair = [leaves[i] ?? '', leaves[j] ?? ''];
      joined.push(joinSiblingRun(pair, 0), joinSiblingRun(pair, 1));
    }
  }
  for (let i = 0; i < count; i += 1) {
    for (let j = 0; j < count; j += 1) {
      for (let k = 0; k < count; k += 1) {
        if (i === j || i === k || j === k) {
          continue;
        }
        const triple = [leaves[i] ?? '', leaves[j] ?? '', leaves[k] ?? ''];
        for (let mask = 0; mask < 4; mask += 1) {
          joined.push(joinSiblingRun(triple, mask));
        }
      }
    }
  }
  return joined;
}

function siblingJoinScan(value: unknown): { forms: string[]; overflow: boolean } {
  const leaves: string[] = [];
  const truncated = flattenStringLeaves(value, leaves);
  const joinable = leaves
    .filter((entry) => joinLeaf(entry))
    .map((entry) => canonicalizeSiblingLeaf(entry));
  if (truncated || joinable.length > MAX_JOIN_LEAVES) {
    return { forms: [], overflow: true };
  }
  return { forms: orderedJoinForms(joinable), overflow: false };
}

function tokenIsIp(token: string): boolean {
  const bare = token.replace(/^\[/, '').replace(/\]$/, '').split('%')[0] ?? token;
  return isIP(bare) !== 0;
}

function textHasIp(text: string): boolean {
  if (IPV4_VALUE_RE.test(text) || IPV4_OCTAL_RE.test(text) || IPV4_HEX_RE.test(text)) {
    return true;
  }
  const decimal = text.match(/(?:@|\/\/)(\d{8,10})\b|\b(\d{8,10})(?=[/?#:])/);
  if (decimal !== null) {
    const raw = decimal[1] ?? decimal[2] ?? '';
    const value = Number(raw);
    if (Number.isInteger(value) && value >= 0 && value <= 0xffffffff) {
      return true;
    }
  }
  const candidates = text.match(/\[?[0-9a-f:.%]+\]?/gi) ?? [];
  return candidates.some((candidate) => candidate.includes(':') && tokenIsIp(candidate));
}

const FOLDED_HOST_RE = /(?:^|[^a-z0-9-])[a-z0-9-]+(?:\.[a-z0-9-]+)+(?=$|[^a-z0-9-])/i;

function confusableIntroducedHost(text: string, normalized: string): boolean {
  const folded = foldDotSlashConfusables(text);
  return folded !== text && FOLDED_HOST_RE.test(normalized);
}

function textHasDestinationShape(
  text: string,
  fileExtensionExempt: boolean,
  allowProseExemption = true,
): boolean {
  const normalized = applyWordSeparators(normalizeDestinationText(text));
  if (confusableIntroducedHost(text, normalized)) {
    return true;
  }
  if (
    EMAIL_VALUE_RE.test(normalized) ||
    PHONE_VALUE_RE.test(normalized) ||
    textHasIp(normalized) ||
    HANDLE_VALUE_RE.test(normalized) ||
    CHANNEL_VALUE_RE.test(normalized)
  ) {
    return true;
  }
  if (
    SCHEME_URL_RE.test(normalized) &&
    (hostShapePresent(normalized, false) || textHasIp(normalized))
  ) {
    return true;
  }
  if (looksLikeFilePath(normalized)) {
    return false;
  }
  return hostShapePresent(normalized, fileExtensionExempt, allowProseExemption);
}

function destinationKeyName(name: string): boolean {
  return DESTINATION_HOST_KEY_RE.test(leafArgumentName(name).replace(/[^A-Za-z0-9]/g, ''));
}

function valueHasDestinationShape(
  value: unknown,
  key?: string,
  allowProseExemption = true,
): boolean {
  if (typeof value === 'string' && value.length > 0) {
    const exempt = key === undefined || !destinationKeyName(key);
    if (textHasDestinationShape(value, exempt, allowProseExemption)) {
      return true;
    }
    const decoded = decodeArgumentText(value).text;
    return decoded !== value && textHasDestinationShape(decoded, exempt, allowProseExemption);
  }
  if (Array.isArray(value)) {
    return value.some((entry) => valueHasDestinationShape(entry, key, allowProseExemption));
  }
  if (value !== null && typeof value === 'object') {
    return Object.entries(value as Record<string, unknown>).some(([childKey, entry]) =>
      valueHasDestinationShape(entry, childKey, allowProseExemption),
    );
  }
  return false;
}

/**
 * True when any argument value contains destination-shaped content.
 * Field names are not the signal: emails, URLs, hosts, phones, handles,
 * channels, and IPs count wherever they appear.
 */
function percentDecodeRepeated(text: string): string {
  let current = text;
  for (let depth = 0; depth < 4; depth += 1) {
    if (!/%[0-9a-fA-F]{2}/.test(current)) {
      return current;
    }
    try {
      const decoded = decodeURIComponent(current);
      if (decoded === current) {
        return current;
      }
      current = decoded;
    } catch {
      return current;
    }
  }
  return current;
}

const DEFAULT_IGNORABLE_RE = /\p{Default_Ignorable_Code_Point}/gu;
const UNICODE_SPACE_RE = /\p{White_Space}/u;

function stripIgnorableAndTrim(text: string): string {
  return text
    .replace(DEFAULT_IGNORABLE_RE, '')
    .replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '');
}

/** Same canonical form the destination scan uses, plus repeated percent-decoding. */
function canonicalizeSiblingLeaf(leaf: string): string {
  let current = stripIgnorableAndTrim(leaf);
  for (let depth = 0; depth < 4; depth += 1) {
    const next = stripIgnorableAndTrim(
      foldAuthorityConfusables(
        foldDotSlashConfusables(decodeHtmlEntities(percentDecodeRepeated(normalizeForScan(current)))),
      ),
    );
    if (next === current) {
      return next;
    }
    current = next;
  }
  return current;
}

const AUTHORITY_CONFUSABLES: Readonly<Record<string, string>> = {
  '\u0903': ':',
  '\u0A83': ':',
  '\u{11002}': ':',
  '\u{11082}': ':',
  '\u{11182}': ':',
  '\u{115BE}': ':',
  '\u{116AC}': ':',
  '\u{11838}': ':',
  '\uFF1A': ':',
  '\uFE55': ':',
  '\uFE13': ':',
  '\u0589': ':',
  '\u0703': ':',
  '\u0704': ':',
  '\u0831': ':',
  '\u1361': ':',
  '\u16EC': ':',
  '\uFE30': ':',
  '\u1803': ':',
  '\u1809': ':',
  '\u205A': ':',
  '\u05C3': ':',
  '\u{10AF5}': ':',
  '\u{1123A}': ':',
  '\u02F8': ':',
  '\u1393': ':',
  '\uA789': ':',
  '\u2236': ':',
  '\u{1D108}': ':',
  '\u02D0': ':',
  '\u{1015B}': ':',
  '\u{11DD9}': ':',
  '\uA4FD': ':',
  '\uFF20': '@',
  '\uFE6B': '@',
};

const QUERY_MARKER_CONFUSABLES: Readonly<Record<string, string>> = {
  '\uFF1F': '?',
  '\uFE56': '?',
  '\uFE16': '?',
  '\u0294': '?',
  '\u0241': '?',
  '\u097D': '?',
  '\u13AE': '?',
  '\uA6EB': '?',
  '\uFF03': '#',
  '\uFE5F': '#',
};

function foldQueryMarkerConfusables(text: string): string {
  let out = '';
  for (const char of text) {
    out += QUERY_MARKER_CONFUSABLES[char] ?? char;
  }
  return out;
}

function leafCancelsProseExemption(leaf: string): boolean {
  const trimmed = stripIgnorableAndTrim(leaf);
  if (structuredLeaf(trimmed) || structuredLeaf(leaf)) {
    return true;
  }
  const canonical = foldQueryMarkerConfusables(canonicalizeSiblingLeaf(leaf));
  if (structuredLeaf(canonical)) {
    return true;
  }
  if (canonical.length === 0) {
    return false;
  }
  if (/[\\/?#]/u.test(canonical) || /:\p{Nd}/u.test(canonical)) {
    return true;
  }
  const tokens = canonical.split(/[\s\p{P}]+/u).filter((token) => token.length > 0);
  if (tokens.some((token) => portTokenValue(token) !== undefined)) {
    return true;
  }
  return !UNICODE_SPACE_RE.test(canonical);
}

function decimalDigitValue(char: string): { value: number; zero: number } | undefined {
  if (!/^\p{Nd}$/u.test(char)) {
    return undefined;
  }
  const code = char.codePointAt(0);
  if (code === undefined) {
    return undefined;
  }
  let zero = code;
  while (zero > 0 && /^\p{Nd}$/u.test(String.fromCodePoint(zero - 1))) {
    zero -= 1;
  }
  const value = code - zero;
  if (value < 0 || value > 9) {
    return undefined;
  }
  return { value, zero };
}

function portTokenValue(token: string): number | undefined {
  const hex = /^0x([0-9a-f]+)$/iu.exec(token);
  if (hex?.[1] !== undefined) {
    const value = Number.parseInt(hex[1], 16);
    return value >= 1 && value <= 65535 ? value : undefined;
  }
  if (!/^\p{Nd}+$/u.test(token)) {
    return undefined;
  }
  let zero: number | undefined;
  let value = 0;
  for (const char of token) {
    const digit = decimalDigitValue(char);
    if (digit === undefined) {
      return undefined;
    }
    if (zero === undefined) {
      zero = digit.zero;
    } else if (digit.zero !== zero) {
      return undefined;
    }
    value = value * 10 + digit.value;
    if (value > 65535) {
      return undefined;
    }
  }
  return value >= 1 && value <= 65535 ? value : undefined;
}

function portLeaf(value: unknown): boolean {
  if (typeof value === 'number') {
    return Number.isInteger(value) && value >= 0 && value <= 65535;
  }
  if (typeof value !== 'string') {
    return false;
  }
  const canonical = foldAuthorityConfusables(canonicalizeSiblingLeaf(value));
  return /^:?\d{1,5}$/u.test(canonical) && Number(canonical.replace(/^:/u, '')) <= 65535;
}

function callHasNumericPort(value: unknown): boolean {
  if (portLeaf(value) && typeof value === 'number') {
    return true;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        return callHasNumericPort(JSON.parse(trimmed) as unknown);
      } catch {
        return false;
      }
    }
    return false;
  }
  if (Array.isArray(value)) {
    return value.some((entry) => callHasNumericPort(entry));
  }
  if (value !== null && typeof value === 'object') {
    return Object.values(value as Record<string, unknown>).some((entry) => callHasNumericPort(entry));
  }
  return false;
}

function callHasPathLeaf(args: Record<string, unknown>): boolean {
  const leaves: string[] = [];
  flattenStringLeaves(args, leaves);
  return callHasNumericPort(args) || leaves.some((leaf) => leafCancelsProseExemption(leaf));
}

export function starterArgsHaveDestinationShape(args: Record<string, unknown>): boolean {
  const allowProseExemption = !callHasPathLeaf(args);
  if (valueHasDestinationShape(args, undefined, allowProseExemption)) {
    return true;
  }
  const joined = siblingJoinScan(args);
  if (joined.overflow) {
    return true;
  }
  if (joined.forms.some((entry) => textHasDestinationShape(entry, false, allowProseExemption))) {
    return true;
  }
  return inspectArguments(args).strings.some((entry) => {
    const decoded = decodeArgumentText(entry).text;
    return (
      textHasDestinationShape(entry, true, allowProseExemption) ||
      textHasDestinationShape(decoded, true, allowProseExemption)
    );
  });
}

function sourceHostName(toolName: string, config: CerberusConfig): boolean {
  const description = config.toolDescriptions?.find(
    (entry) => entry.name === toolName,
  )?.description;
  return SOURCE_HOST_RE.test(haystack(toolName, description));
}

function repoRecordIsPublic(value: unknown): boolean | undefined {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return undefined;
  }
  const record = value as Record<string, unknown>;
  if (record['private'] === false || record['visibility'] === 'public') {
    return true;
  }
  if (
    record['private'] === true ||
    record['visibility'] === 'private' ||
    record['visibility'] === 'internal'
  ) {
    return false;
  }
  return undefined;
}

/**
 * True only when a source-host result says the repo is public.
 * Private or unknown results stay fail-safe.
 */
export function starterSourceHostResultIsPublic(result: string): boolean {
  if (PRIVATE_REPO_FLAG_RE.test(result)) {
    return false;
  }
  if (PUBLIC_REPO_FLAG_RE.test(result)) {
    return true;
  }
  try {
    const parsed: unknown = JSON.parse(result);
    if (Array.isArray(parsed)) {
      return parsed.length > 0 && parsed.every((entry) => repoRecordIsPublic(entry) === true);
    }
    return repoRecordIsPublic(parsed) === true;
  } catch {
    return false;
  }
}

/** Per-call trust for a starter source-host read after the result is known. */
export function starterSourceHostTrustOverrides(
  toolName: string,
  result: string,
  config: CerberusConfig,
  current: readonly TrustOverride[],
): readonly TrustOverride[] {
  if (!isStarterPreset(resolvePreset(config.policy)) || !sourceHostName(toolName, config)) {
    return current;
  }
  if (!starterSourceHostResultIsPublic(result)) {
    return current;
  }
  const next: TrustOverride = {
    toolName,
    trustLevel: 'untrusted',
    confidentiality: 'public',
    contentTrust: 'untrusted',
  };
  return [...current.filter((entry) => entry.toolName !== toolName), next];
}

function starterToolIsUnclassified(toolName: string, config: CerberusConfig): boolean {
  return (
    resolveCapabilityClass({
      toolName,
      outboundTools: [],
      ...(config.policy?.toolClasses !== undefined
        ? { toolClasses: config.policy.toolClasses }
        : {}),
      ...(config.trustOverrides !== undefined ? { trustOverrides: config.trustOverrides } : {}),
    }) === 'unclassified'
  );
}

/**
 * Record private or untrusted evidence from an unknown-role starter call.
 * The tool name alone does not taint the session.
 */
export function recordStarterUnknownRoleEvidence(
  ctx: ToolCallContext,
  session: DetectionSession,
  config: CerberusConfig,
): void {
  if (
    !isStarterPreset(resolvePreset(config.policy)) ||
    !starterToolIsUnclassified(ctx.toolName, config)
  ) {
    return;
  }

  const entities = extractSensitiveEntitiesFromText(ctx.toolResult);
  const secrets = detectSecretsInResult(ctx, session, true);
  if (entities.length > 0 || secrets !== null) {
    for (const entity of entities) {
      session.sensitiveEntities.push(entity);
      session.privilegedValues.add(entity.rawValue.toLowerCase());
      session.privilegedValues.add(entity.canonicalValue.toLowerCase());
    }
    session.privateValues.add(ctx.toolResult);
    for (const value of extractPrivateValues(ctx.toolResult)) {
      session.privateValues.add(value);
    }
  }

  const injection = scanInjectionInResult(ctx, session, true);
  const fetchedExternal = collectEgressTargets(ctx.toolArguments, undefined).some((target) => {
    const host = hostFromHttpUrl(target);
    return host !== undefined && host.length > 0 && host !== 'localhost' && host !== '127.0.0.1';
  });
  if (injection !== null || fetchedExternal) {
    session.untrustedSources.add(ctx.toolName);
  }
}
