/**
 * SSRF and private-network egress checks for URL-bearing tool arguments.
 *
 * Literal hosts are classified without DNS. An optional host-supplied
 * resolver can reject public names that resolve to private addresses.
 */

import { domainToASCII } from 'node:url';
import type { CerberusConfig } from '../types/config.js';
import { resolvePreset } from './defaults.js';
import { destinationsFromSchema, resourcesFromSchema, type ToolPolicySchema } from './schema.js';
import type { PolicyPreset, SsrfConfig, SsrfResolvedHosts } from './types.js';
import { looksLikeUrl, nestedUrlsFromTarget } from './url-egress.js';
import { walkArguments } from './walk.js';

const URL_ARG_KEY_RE =
  /^(?:url|uri|href|endpoint|host|hostname|dest|destination|target|link|callback|webhook|proxy|fetch)$/i;
const SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;
const NETWORK_SCHEMES = [
  'https',
  'http',
  'wss',
  'ws',
  'ftps',
  'ftp',
  'file',
  'gopher',
  'dict',
  'data',
  'javascript',
  'vbscript',
  'mailto',
] as const;
const ALLOWED_SCHEMES = new Set(['http:', 'https:', 'data:']);
const DENIED_SCHEMES = NETWORK_SCHEMES.filter((scheme) => !ALLOWED_SCHEMES.has(`${scheme}:`));
const EMBEDDED_SCHEMES = [...DENIED_SCHEMES, 'data', 'https', 'http', 'wss', 'ws'] as const;
const NETWORK_SCHEME_RE = new RegExp(`^(?:${NETWORK_SCHEMES.join('|')}):`, 'i');
const FETCH_TOOL_RE =
  /(?:http|fetch|request|webhook|curl|browse|navigate|url|download|proxy|get[_-]?url|open[_-]?url)/i;
const SEARCH_TOOL_RE = /(?:search|query|lookup|docs)/i;
const MESSAGING_TOOL_RE = /(?:e?mail|smtp|slack|chat|sms|teams|discord|gmail|message)/i;
const CLASSIFICATION_CACHE = new Map<string, ToolScanMode>();
const DEFAULT_DNS_TIMEOUT_MS = 2_000;
const LOCALHOST_NAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
]);
const EMBEDDED_URL_RE = new RegExp(
  `(?:(?:${EMBEDDED_SCHEMES.join('|')}):[\\s]*[^\\s"'<>]*|\\/\\/[^\\s"'<>]+)`,
  'gi',
);
const EMBEDDED_CONTENT_URL_RE = new RegExp(
  `(?:(?<![A-Za-z+._-])(?:${EMBEDDED_SCHEMES.join('|')}):[\\s]*[^\\s"'<>]*|\\/\\/[^\\s"'<>]+)`,
  'gi',
);
const PATH_SEPARATOR_RE = /[/\\\u2044\u2215\u29f8\uff0f\uff3c]/u;
const ENCODED_PATH_RE = /%(?:2f|5c|2e)/iu;
const MAX_DECODE_ROUNDS = 3;

export interface SsrfInspection {
  readonly blocked: boolean;
  readonly reason?: string;
  readonly target?: string;
}

interface ParsedTarget {
  readonly raw: string;
  readonly scheme?: string;
  readonly host?: string;
}

type ToolScanMode = 'all' | 'messaging' | 'search';

function ssrfConfig(config: CerberusConfig): SsrfConfig | undefined {
  return config.policy?.ssrf;
}

/** Whether private-network egress is denied for this policy. */
export function ssrfProtectionEnabled(
  policy: CerberusConfig['policy'],
  preset: PolicyPreset = resolvePreset(policy),
): boolean {
  if (policy?.ssrf?.enabled !== undefined) {
    return policy.ssrf.enabled;
  }
  return preset === 'protect' || preset === 'strict';
}

function dnsCheckEnabled(config: CerberusConfig): boolean {
  return ssrfConfig(config)?.dnsCheck === true;
}

function pushUnique(out: string[], value: string): void {
  const trimmed = value.trim();
  if (trimmed.length > 0 && !out.includes(trimmed)) {
    out.push(trimmed);
  }
}

function decodeRepeated(value: string): string {
  if (!value.includes('%')) {
    return value;
  }
  let current = value;
  for (let round = 0; round < MAX_DECODE_ROUNDS; round += 1) {
    try {
      const decoded = decodeURIComponent(current.replace(/\+/g, '%20'));
      if (decoded === current) {
        break;
      }
      current = decoded;
    } catch {
      break;
    }
  }
  return current;
}

function stripHostDecorations(host: string): string {
  let value = host.trim().toLowerCase();
  if (value.startsWith('[') && value.endsWith(']')) {
    value = value.slice(1, -1);
  }
  const zone = value.indexOf('%');
  if (zone >= 0) {
    value = value.slice(0, zone);
  }
  while (value.endsWith('.')) {
    value = value.slice(0, -1);
  }
  return value;
}

function normalizeHost(host: string): string {
  const stripped = stripHostDecorations(decodeRepeated(host).normalize('NFKC'));
  if (stripped.length === 0) {
    return stripped;
  }
  // domainToASCII() also rewrites IPv4 encodings such as "1" and "0x10".
  if (parseIpv4Address(stripped) !== undefined || parseIpv6Hextets(stripped) !== undefined) {
    return stripped;
  }
  if (/[a-z]/iu.test(stripped) || /[^\u0020-\u007e]/u.test(stripped)) {
    const ascii = domainToASCII(stripped);
    return ascii.length > 0 ? ascii.toLowerCase() : stripped;
  }
  return stripped;
}

function parseIpv4Part(part: string): number | undefined {
  if (part.length === 0) {
    return undefined;
  }
  if (/^0x[0-9a-f]+$/iu.test(part)) {
    const value = Number.parseInt(part.slice(2), 16);
    return Number.isFinite(value) ? value : undefined;
  }
  if (/^0[0-7]+$/u.test(part)) {
    const value = Number.parseInt(part, 8);
    return Number.isFinite(value) ? value : undefined;
  }
  if (part === '0' || /^[1-9][0-9]*$/u.test(part)) {
    const value = Number.parseInt(part, 10);
    return Number.isFinite(value) ? value : undefined;
  }
  return undefined;
}

/** Parse dotted, short-form, decimal, octal, or hex IPv4 into a uint32. */
export function parseIpv4Address(host: string): number | undefined {
  const value = stripHostDecorations(host);
  if (value.length === 0 || value.includes(':')) {
    return undefined;
  }
  const parts = value.split('.');
  if (parts.length === 0 || parts.length > 4) {
    return undefined;
  }
  const numbers: number[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === undefined) {
      return undefined;
    }
    numbers.push(parsed);
  }
  if (numbers.length === 1) {
    const only = numbers[0] ?? 0;
    return only >= 0 && only <= 0xffffffff ? only >>> 0 : undefined;
  }
  if (numbers.length === 2) {
    const head = numbers[0] ?? 0;
    const tail = numbers[1] ?? 0;
    if (head > 0xff || tail > 0xffffff) {
      return undefined;
    }
    return ((head << 24) | tail) >>> 0;
  }
  if (numbers.length === 3) {
    const a = numbers[0] ?? 0;
    const b = numbers[1] ?? 0;
    const tail = numbers[2] ?? 0;
    if (a > 0xff || b > 0xff || tail > 0xffff) {
      return undefined;
    }
    return ((a << 24) | (b << 16) | tail) >>> 0;
  }
  if (numbers.some((entry) => entry > 0xff)) {
    return undefined;
  }
  return (
    (((numbers[0] ?? 0) << 24) |
      ((numbers[1] ?? 0) << 16) |
      ((numbers[2] ?? 0) << 8) |
      (numbers[3] ?? 0)) >>>
    0
  );
}

function ipv4Octets(value: number): readonly [number, number, number, number] {
  return [(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff];
}

function ipv4IsPrivateOrReserved(value: number): boolean {
  const [a, b] = ipv4Octets(value);
  if (a === 0 || a === 10 || a === 127) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a >= 224) {
    return true;
  }
  return false;
}

function parseIpv6Hextets(host: string): number[] | undefined {
  let value = stripHostDecorations(host);
  if (!value.includes(':')) {
    return undefined;
  }
  const dotted = /:(\d{1,3}(?:\.\d{1,3}){3})$/u.exec(value);
  if (dotted?.[1] !== undefined) {
    const ipv4 = parseIpv4Address(dotted[1]);
    if (ipv4 === undefined) {
      return undefined;
    }
    const [a, b, c, d] = ipv4Octets(ipv4);
    value = `${value.slice(0, dotted.index + 1)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = value.split('::');
  if (halves.length > 2) {
    return undefined;
  }
  const parseSide = (side: string): number[] | undefined => {
    if (side.length === 0) {
      return [];
    }
    const parts = side.split(':');
    const out: number[] = [];
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/iu.test(part)) {
        return undefined;
      }
      out.push(Number.parseInt(part, 16));
    }
    return out;
  };
  const left = parseSide(halves[0] ?? '');
  const right = halves.length === 2 ? parseSide(halves[1] ?? '') : [];
  if (left === undefined || right === undefined) {
    return undefined;
  }
  if (halves.length === 1) {
    return left.length === 8 ? left : undefined;
  }
  const fill = 8 - left.length - right.length;
  if (fill < 0) {
    return undefined;
  }
  return [...left, ...Array.from({ length: fill }, () => 0), ...right];
}

function ipv6IsPrivateOrReserved(hextets: readonly number[]): boolean {
  const first = hextets[0] ?? 0;
  if (hextets.every((entry, index) => (index === 7 ? entry === 1 : entry === 0))) {
    return true;
  }
  if (hextets.every((entry) => entry === 0)) {
    return true;
  }
  if ((first & 0xfe00) === 0xfc00) {
    return true;
  }
  if ((first & 0xffc0) === 0xfe80) {
    return true;
  }
  if ((first & 0xff00) === 0xff00) {
    return true;
  }
  const mapped =
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff;
  const compatible =
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0 &&
    !hextets.every((entry, index) => (index === 7 ? entry === 1 : entry === 0));
  if (mapped || compatible) {
    const ipv4 = (((hextets[6] ?? 0) << 16) | (hextets[7] ?? 0)) >>> 0;
    return ipv4IsPrivateOrReserved(ipv4);
  }
  if (first === 0x2002) {
    const ipv4 = (((hextets[1] ?? 0) << 16) | (hextets[2] ?? 0)) >>> 0;
    return ipv4IsPrivateOrReserved(ipv4);
  }
  if (first === 0x2001 && (hextets[1] ?? 0) === 0) {
    const server = (((hextets[2] ?? 0) << 16) | (hextets[3] ?? 0)) >>> 0;
    const client = ~(((hextets[6] ?? 0) << 16) | (hextets[7] ?? 0)) >>> 0;
    return ipv4IsPrivateOrReserved(server) || ipv4IsPrivateOrReserved(client);
  }
  if (first === 0x0064 && (hextets[1] ?? 0) === 0xff9b) {
    const ipv4 = (((hextets[6] ?? 0) << 16) | (hextets[7] ?? 0)) >>> 0;
    return ipv4IsPrivateOrReserved(ipv4);
  }
  return false;
}

function hostnameIsLocalName(host: string): boolean {
  if (LOCALHOST_NAMES.has(host) || host.endsWith('.localhost')) {
    return true;
  }
  return (
    host.endsWith('.internal') || host.endsWith('.local') || host === 'metadata.google.internal'
  );
}

function parseAllowlistEntry(entry: string): { host: string; includeSubdomains: boolean } {
  let raw = (entry.replace(/^[a-z][a-z0-9+.-]*:\/\//iu, '').split('/')[0] ?? entry).trim();
  let includeSubdomains = false;
  if (raw.startsWith('*.')) {
    includeSubdomains = true;
    raw = raw.slice(2);
  } else if (raw.startsWith('.')) {
    includeSubdomains = true;
    raw = raw.slice(1);
  }
  return { host: normalizeHost(raw), includeSubdomains };
}

function allowlistMatches(host: string, allowlist: readonly string[] | undefined): boolean {
  if (allowlist === undefined || allowlist.length === 0) {
    return false;
  }
  const needle = normalizeHost(host);
  return allowlist.some((entry) => {
    const allowed = parseAllowlistEntry(entry);
    if (allowed.host.length === 0) {
      return false;
    }
    if (needle === allowed.host) {
      return true;
    }
    return allowed.includeSubdomains && needle.endsWith(`.${allowed.host}`);
  });
}

/** True when a hostname or IP literal is loopback, private, link-local, or otherwise reserved. */
export function hostIsPrivateOrReserved(host: string): boolean {
  const normalized = normalizeHost(host);
  if (normalized.length === 0) {
    return false;
  }
  if (hostnameIsLocalName(normalized)) {
    return true;
  }
  const ipv4 = parseIpv4Address(normalized);
  if (ipv4 !== undefined) {
    return ipv4IsPrivateOrReserved(ipv4);
  }
  const ipv6 = parseIpv6Hextets(normalized);
  return ipv6 !== undefined && ipv6IsPrivateOrReserved(ipv6);
}

/**
 * WHATWG basic URL parser preprocessing: strip leading and trailing C0
 * controls and spaces, then remove every ASCII tab, LF, and CR.
 */
function preprocessWhatwgUrl(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) <= 0x20) {
    start += 1;
  }
  while (end > start && value.charCodeAt(end - 1) <= 0x20) {
    end -= 1;
  }
  const sliced = start === 0 && end === value.length ? value : value.slice(start, end);
  return /[\t\n\r]/u.test(sliced) ? sliced.replace(/[\t\n\r]/gu, '') : sliced;
}

function isSingleUrlCandidate(value: string): boolean {
  const prepared = preprocessWhatwgUrl(value);
  if (prepared.length === 0) {
    return false;
  }
  if (/\s/u.test(prepared)) {
    return /^[a-z][a-z0-9+.-]*:\s+\S+$/iu.test(prepared);
  }
  return (
    prepared.startsWith('//') ||
    hasUrlLikeMarker(prepared) ||
    looksLikeHostLiteral(prepared) ||
    looksLikeBareHostname(prepared)
  );
}

function firstSchemeWord(rest: string): string | undefined {
  const match = /^\s+(\S+)/u.exec(rest);
  return match?.[1];
}

function wordLooksLikeHostOrPath(word: string): boolean {
  const decoded = decodeRepeated(word);
  for (const candidate of [word, decoded]) {
    if (tokenHasPathCharacter(candidate)) {
      return true;
    }
    const host = candidate.replace(/[/?#].*$/u, '');
    if (
      hostnameIsLocalName(normalizeHost(host)) ||
      parseIpv4Address(host) !== undefined ||
      parseIpv6Hextets(host) !== undefined ||
      looksLikeEncodedIpv4Literal(host) ||
      (/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/iu.test(host) &&
        !/\.(?:js|ts|jsx|tsx|json|txt|md|py|rb|go|rs|java|c|h|cpp|css|html|xml|yml|yaml|toml|lock|map)$/iu.test(
          host,
        ))
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Content-only exemption: scheme followed by whitespace and a word that is
 * not a host or path. Destination-typed values never use this exemption.
 */
function tokenHasPathCharacter(token: string): boolean {
  const decoded = decodeRepeated(token);
  for (const candidate of [token, decoded]) {
    const normalized = candidate.normalize('NFKC');
    if (normalized.startsWith('/*')) {
      continue;
    }
    if (
      PATH_SEPARATOR_RE.test(normalized) ||
      ENCODED_PATH_RE.test(candidate) ||
      normalized.startsWith('~') ||
      normalized.startsWith('.')
    ) {
      return true;
    }
  }
  return false;
}

function isContentProseExemption(value: string): boolean {
  const prepared = preprocessWhatwgUrl(decodeRepeated(preprocessWhatwgUrl(value)));
  const match = /^([a-z][a-z0-9+.-]*):(.*)$/iu.exec(prepared);
  if (match === null) {
    return false;
  }
  const scheme = `${(match[1] ?? '').toLowerCase()}:`;
  const rest = match[2] ?? '';
  const rawWord = firstSchemeWord(rest) ?? /^(\S+)/u.exec(rest)?.[1] ?? undefined;
  if (rawWord === undefined) {
    return false;
  }
  const word = rawWord.replace(/["'`,()}\]]+$/u, '');
  if (tokenHasPathCharacter(word)) {
    return false;
  }
  if (word.length === 0) {
    return scheme === 'file:';
  }
  if (scheme === 'javascript:' || scheme === 'vbscript:') {
    return false;
  }
  if (scheme === 'file:') {
    const host = word.replace(/[/?#].*$/u, '');
    if (/^\d+$/u.test(host)) {
      return true;
    }
    return !wordLooksLikeHostOrPath(word);
  }
  if (!/^[A-Za-z][A-Za-z0-9._-]*$/u.test(word)) {
    return false;
  }
  return !wordLooksLikeHostOrPath(word);
}

function schemeOf(value: string): string | undefined {
  const prepared = preprocessWhatwgUrl(value);
  if (prepared.startsWith('//')) {
    return 'http:';
  }
  const match = NETWORK_SCHEME_RE.exec(prepared) ?? SCHEME_RE.exec(prepared);
  if (match === null) {
    return undefined;
  }
  const scheme = match[0].toLowerCase();
  return NETWORK_SCHEME_RE.test(prepared) ? scheme : undefined;
}

function parseWhatwgUrl(value: string): URL | undefined {
  const prepared = preprocessWhatwgUrl(value);
  try {
    if (prepared.startsWith('//')) {
      return new URL(prepared, 'http://invalid.invalid');
    }
    if (schemeOf(prepared) === undefined) {
      return undefined;
    }
    return new URL(prepared);
  } catch {
    return undefined;
  }
}

function extractManualUrl(value: string): ParsedTarget | undefined {
  const decoded = decodeRepeated(preprocessWhatwgUrl(value));
  const scheme = schemeOf(decoded);
  if (scheme === undefined) {
    return undefined;
  }
  let rest = decoded.startsWith('//') ? decoded.slice(2) : decoded.slice(scheme.length);
  if (rest.startsWith('//')) {
    rest = rest.slice(2);
  }
  const cut = rest.search(/[/?#]/u);
  const authority = cut >= 0 ? rest.slice(0, cut) : rest;
  const at = authority.lastIndexOf('@');
  const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
  let host = hostPort;
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    host = end >= 0 ? host.slice(0, end + 1) : host;
  } else {
    const colon = host.lastIndexOf(':');
    if (colon >= 0 && host.indexOf(':') === colon) {
      host = host.slice(0, colon);
    }
  }
  return host.length > 0 ? { raw: value, scheme, host } : { raw: value, scheme };
}

function parsedFromWhatwg(raw: string, url: URL): ParsedTarget {
  return url.hostname.length > 0
    ? { raw, scheme: url.protocol.toLowerCase(), host: url.hostname }
    : { raw, scheme: url.protocol.toLowerCase() };
}

function hasUrlLikeMarker(value: string): boolean {
  return (
    value.includes(':') ||
    value.includes('//') ||
    value.includes('%') ||
    value.includes('\\') ||
    value.includes('@')
  );
}

function looksLikeBareHostname(value: string): boolean {
  if (value.length === 0 || /\s/u.test(value)) {
    return false;
  }
  return looksLikeHostLiteral(value) || looksLikeDnsHostname(normalizeHost(value));
}

function parseTarget(value: string): ParsedTarget {
  const prepared = preprocessWhatwgUrl(value);
  if (!hasUrlLikeMarker(prepared) && !prepared.startsWith('//')) {
    if (looksLikeBareHostname(prepared)) {
      return { raw: value, host: prepared };
    }
    return { raw: value };
  }
  const decoded = decodeRepeated(prepared);
  for (const candidate of [prepared, decoded, preprocessWhatwgUrl(decoded)]) {
    const url = parseWhatwgUrl(candidate);
    if (url !== undefined) {
      return parsedFromWhatwg(value, url);
    }
  }
  const urlLike =
    schemeOf(prepared) !== undefined ||
    schemeOf(decoded) !== undefined ||
    looksLikeUrl(prepared) ||
    looksLikeUrl(decoded) ||
    prepared.startsWith('//') ||
    decoded.startsWith('//');
  if (urlLike) {
    const manual = extractManualUrl(decoded) ?? extractManualUrl(prepared);
    if (manual !== undefined) {
      return manual;
    }
  }
  const email = /^[^\s@]+@([^\s@]+)$/u.exec(decoded);
  if (email?.[1] !== undefined) {
    return { raw: value, host: email[1] };
  }
  return { raw: value, host: prepared };
}

function looksLikeEncodedIpv4Literal(host: string): boolean {
  const value = stripHostDecorations(host);
  if (value.includes('.')) {
    return parseIpv4Address(value) !== undefined;
  }
  if (/^0x[0-9a-f]{5,}$/iu.test(value) || /^0[0-7]{8,}$/u.test(value)) {
    return parseIpv4Address(value) !== undefined;
  }
  if (/^[1-9][0-9]{7,}$/u.test(value)) {
    return parseIpv4Address(value) !== undefined;
  }
  return false;
}

function looksLikeHostLiteral(value: string): boolean {
  const normalized = normalizeHost(value);
  return (
    hostnameIsLocalName(normalized) ||
    looksLikeEncodedIpv4Literal(normalized) ||
    parseIpv6Hextets(normalized) !== undefined
  );
}

function looksLikeUrlBearing(value: string): boolean {
  const prepared = preprocessWhatwgUrl(value);
  if (prepared.length === 0) {
    return false;
  }
  if (hasUrlLikeMarker(prepared) || prepared.startsWith('//')) {
    if (
      prepared.startsWith('//') ||
      looksLikeUrl(prepared) ||
      schemeOf(prepared) !== undefined ||
      schemeOf(decodeRepeated(prepared)) !== undefined
    ) {
      return true;
    }
  }
  return looksLikeHostLiteral(prepared);
}

function toolIdentity(toolName: string | undefined, schema: ToolPolicySchema | undefined): string {
  return `${toolName ?? ''} ${schema?.toolName ?? ''} ${schema?.connectorId ?? ''} ${schema?.operation ?? ''}`;
}

function isMessagingTool(
  toolName: string | undefined,
  schema: ToolPolicySchema | undefined,
): boolean {
  return MESSAGING_TOOL_RE.test(toolIdentity(toolName, schema));
}

function hasFetchNameSignal(
  toolName: string | undefined,
  schema: ToolPolicySchema | undefined,
): boolean {
  const identity = toolIdentity(toolName, schema);
  if (FETCH_TOOL_RE.test(identity)) {
    return true;
  }
  return schema?.arguments.some((argument) => URL_ARG_KEY_RE.test(argument.name)) === true;
}

function isHttpCapableTool(
  toolName: string | undefined,
  schema: ToolPolicySchema | undefined,
  capability: string | undefined,
): boolean {
  if (hasFetchNameSignal(toolName, schema)) {
    return true;
  }
  if (capability !== 'read-untrusted') {
    return false;
  }
  // Search tools stay on the quoted-query path unless the name also looks like fetch.
  return !SEARCH_TOOL_RE.test(toolIdentity(toolName, schema));
}

function classificationKey(
  toolName: string | undefined,
  schema: ToolPolicySchema | undefined,
  capability: string | undefined,
): string {
  const argumentNames = schema?.arguments.map((argument) => argument.name).join(',') ?? '';
  return `${toolName ?? ''}|${schema?.toolName ?? ''}|${schema?.connectorId ?? ''}|${schema?.operation ?? ''}|${capability ?? ''}|${argumentNames}`;
}

function toolScanMode(
  toolName: string | undefined,
  schema: ToolPolicySchema | undefined,
  capability: string | undefined,
): ToolScanMode {
  const key = classificationKey(toolName, schema, capability);
  const cached = CLASSIFICATION_CACHE.get(key);
  if (cached !== undefined) {
    return cached;
  }
  let mode: ToolScanMode;
  if (isHttpCapableTool(toolName, schema, capability)) {
    mode = 'all';
  } else if (isMessagingTool(toolName, schema)) {
    mode = 'messaging';
  } else if (SEARCH_TOOL_RE.test(toolIdentity(toolName, schema))) {
    mode = 'search';
  } else {
    mode = 'all';
  }
  CLASSIFICATION_CACHE.set(key, mode);
  return mode;
}

function looksLikeEmail(value: string): boolean {
  return /^[^\s@]+@[^\s@]+$/u.test(value.trim());
}

function looksLikeNetworkDestination(value: string): boolean {
  return looksLikeUrlBearing(value) || looksLikeEmail(value);
}

function schemaRole(
  schema: ToolPolicySchema | undefined,
  key: string,
): ToolPolicySchema['arguments'][number]['role'] | undefined {
  return schema?.arguments.find((argument) => argument.name === key)?.role;
}

function looksLikeDnsHostname(host: string): boolean {
  return (
    host.length > 0 && parseIpv4Address(host) === undefined && parseIpv6Hextets(host) === undefined
  );
}

function isIncompleteFileSnippet(value: string): boolean {
  const prepared = preprocessWhatwgUrl(value);
  if (!/^file:/iu.test(prepared)) {
    return false;
  }
  try {
    const url = new URL(prepared);
    const hostOk = url.hostname.length > 0 && /^[a-z0-9.-]+$/iu.test(url.hostname);
    const pathOk = url.pathname.length > 1;
    return !hostOk && !pathOk;
  } catch {
    return true;
  }
}

function isEmbeddedContentExemption(value: string): boolean {
  if (isContentProseExemption(value)) {
    return true;
  }
  const prepared = preprocessWhatwgUrl(value);
  return /^[a-z][a-z0-9+.-]*:["'`,()]?$/iu.test(prepared);
}

function continuationLooksLikeHostOrPath(word: string): boolean {
  const decoded = decodeRepeated(word);
  for (const candidate of [word, decoded]) {
    if (tokenHasPathCharacter(candidate)) {
      return true;
    }
    const host = candidate.replace(/[/?#].*$/u, '');
    if (/^\d+$/u.test(host)) {
      continue;
    }
    if (wordLooksLikeHostOrPath(candidate)) {
      return true;
    }
  }
  return false;
}

function continuedHostOrPath(rest: string): string | undefined {
  const spaced = firstSchemeWord(rest);
  const immediate = /^(\S+)/u.exec(rest)?.[1];
  for (const raw of [spaced, immediate]) {
    if (raw === undefined) {
      continue;
    }
    const word = raw.replace(/["'`,()}\]]+$/u, '');
    if (word.length > 0 && continuationLooksLikeHostOrPath(word)) {
      return word;
    }
  }
  return undefined;
}

function extractEmbeddedUrls(text: string, out: string[], allowContentExemption = false): void {
  if (!text.includes(':') && !text.includes('//') && !/[\t\n\r]/u.test(text)) {
    return;
  }
  const pattern = allowContentExemption ? EMBEDDED_CONTENT_URL_RE : EMBEDDED_URL_RE;
  for (const source of [text, preprocessWhatwgUrl(text)]) {
    for (const match of source.matchAll(pattern)) {
      const candidate = match[0] ?? '';
      if (candidate.length === 0) {
        continue;
      }
      const rest = source.slice((match.index ?? 0) + candidate.length);
      const continued = continuedHostOrPath(rest);
      if (
        allowContentExemption &&
        candidate !== text &&
        continued === undefined &&
        (isEmbeddedContentExemption(candidate) || isIncompleteFileSnippet(candidate))
      ) {
        continue;
      }
      pushUnique(out, continued === undefined ? candidate : `${candidate} ${continued}`);
    }
  }
}

const PREPROCESS_CACHE = new WeakMap<object, Map<string, string>>();

function cachedPreprocess(args: Record<string, unknown>, value: string): string {
  let cache = PREPROCESS_CACHE.get(args);
  if (cache === undefined) {
    cache = new Map<string, string>();
    PREPROCESS_CACHE.set(args, cache);
  }
  const hit = cache.get(value);
  if (hit !== undefined) {
    return hit;
  }
  const prepared = preprocessWhatwgUrl(value);
  cache.set(value, prepared);
  return prepared;
}

function targetIsDestinationTyped(
  target: string,
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
): boolean {
  const needle = cachedPreprocess(args, target);
  if (schema !== undefined) {
    for (const destination of destinationsFromSchema(args, schema)) {
      if (
        destination === target ||
        cachedPreprocess(args, destination) === needle ||
        destination.includes(target) ||
        cachedPreprocess(args, destination).includes(needle)
      ) {
        return true;
      }
    }
  }
  for (const entry of walkArguments(args)) {
    if (typeof entry.value !== 'string') {
      continue;
    }
    const role = schemaRole(schema, entry.key);
    if (role !== 'destination' && !URL_ARG_KEY_RE.test(entry.key)) {
      continue;
    }
    if (
      entry.value === target ||
      cachedPreprocess(args, entry.value) === needle ||
      entry.value.includes(target) ||
      cachedPreprocess(args, entry.value).includes(needle)
    ) {
      return true;
    }
  }
  return false;
}

/** Collect URL, host, and destination values that the SSRF check inspects. */
export function collectSsrfTargets(
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
  capability: string | undefined,
  toolName?: string,
): string[] {
  const found: string[] = [];
  const scanMode = toolScanMode(toolName, schema, capability);
  const scanAll = scanMode === 'all';
  const messaging = scanMode === 'messaging';
  if (schema !== undefined) {
    for (const destination of destinationsFromSchema(args, schema)) {
      if (looksLikeNetworkDestination(destination)) {
        pushUnique(found, destination);
      }
    }
    for (const resource of resourcesFromSchema(args, schema)) {
      if (looksLikeUrlBearing(resource)) {
        pushUnique(found, resource);
      }
    }
  }
  for (const entry of walkArguments(args)) {
    if (typeof entry.value !== 'string') {
      continue;
    }
    const key = entry.key;
    const role = schemaRole(schema, key);
    const urlLooking = URL_ARG_KEY_RE.test(key) || looksLikeUrlBearing(entry.value);
    if (
      messaging &&
      !scanAll &&
      !urlLooking &&
      (role === 'content' || role === 'amount' || role === 'identity' || role === 'permission')
    ) {
      continue;
    }
    const destinationTyped = role === 'destination' || URL_ARG_KEY_RE.test(key);
    const contentText =
      !destinationTyped &&
      (role === 'content' || capability === 'memory' || messaging || scanMode === 'search');
    if (scanAll) {
      pushUnique(found, entry.value);
      extractEmbeddedUrls(entry.value, found, contentText);
      continue;
    }
    if (URL_ARG_KEY_RE.test(key) || looksLikeUrlBearing(entry.value)) {
      pushUnique(found, entry.value);
      extractEmbeddedUrls(entry.value, found, contentText);
    }
  }
  const nested: string[] = [];
  for (const target of found) {
    if (!hasUrlLikeMarker(target) && !target.includes('//')) {
      continue;
    }
    if (target.length > 4096 && !isSingleUrlCandidate(target)) {
      continue;
    }
    for (const child of nestedUrlsFromTarget(target)) {
      pushUnique(nested, child);
    }
    extractEmbeddedUrls(target, nested, capability === 'memory' || messaging);
  }
  for (const child of nested) {
    pushUnique(found, child);
  }
  return found;
}

function inspectLiteralTarget(
  target: string,
  allowlist: readonly string[] | undefined,
): SsrfInspection {
  const parsed = parseTarget(target);
  if (parsed.scheme !== undefined && !ALLOWED_SCHEMES.has(parsed.scheme)) {
    return {
      blocked: true,
      target,
      reason: `URL scheme "${parsed.scheme.replace(/:$/u, '')}" is not allowed for network egress: ${target}.`,
    };
  }
  if (parsed.scheme === 'data:') {
    return { blocked: false };
  }
  const host = parsed.host;
  if (host === undefined || host.length === 0) {
    if (parsed.scheme === 'file:') {
      return {
        blocked: true,
        target,
        reason: `URL scheme "file" is not allowed for network egress: ${target}.`,
      };
    }
    return { blocked: false };
  }
  const normalized = normalizeHost(host);
  if (allowlistMatches(normalized, allowlist)) {
    return { blocked: false };
  }
  const urlHost = parsed.scheme !== undefined;
  const privateHost = urlHost
    ? hostIsPrivateOrReserved(normalized)
    : looksLikeHostLiteral(normalized) && hostIsPrivateOrReserved(normalized);
  if (privateHost) {
    return {
      blocked: true,
      target,
      reason: `URL or destination targets a private or reserved address: ${target}.`,
    };
  }
  return { blocked: false };
}

function resolvedAddressesFor(
  host: string,
  resolved: SsrfResolvedHosts | undefined,
): readonly string[] | undefined {
  if (resolved === undefined) {
    return undefined;
  }
  return resolved[normalizeHost(host)] ?? resolved[host];
}

function inspectResolvedTarget(
  target: string,
  allowlist: readonly string[] | undefined,
  resolved: SsrfResolvedHosts | undefined,
  dnsRequired: boolean,
): SsrfInspection {
  const literal = inspectLiteralTarget(target, allowlist);
  if (literal.blocked || !dnsRequired) {
    return literal;
  }
  const parsed = parseTarget(target);
  if (parsed.scheme === 'data:' || parsed.host === undefined) {
    return literal;
  }
  const host = normalizeHost(parsed.host);
  if (
    allowlistMatches(host, allowlist) ||
    parseIpv4Address(host) !== undefined ||
    parseIpv6Hextets(host) !== undefined ||
    !looksLikeDnsHostname(host)
  ) {
    return literal;
  }
  const addresses = resolvedAddressesFor(host, resolved);
  if (addresses === undefined) {
    return {
      blocked: true,
      target,
      reason: `DNS resolution check did not complete for host: ${host}.`,
    };
  }
  if (addresses.length === 0) {
    return {
      blocked: true,
      target,
      reason: `DNS resolution returned no addresses for host: ${host}.`,
    };
  }
  for (const address of addresses) {
    if (hostIsPrivateOrReserved(address) && !allowlistMatches(address, allowlist)) {
      return {
        blocked: true,
        target,
        reason: `Host "${host}" resolved to a private or reserved address: ${address}.`,
      };
    }
  }
  return { blocked: false };
}

/** Inspect collected targets for SSRF, including optional DNS results. */
export function inspectSsrfTargets(input: {
  readonly args: Record<string, unknown>;
  readonly schema: ToolPolicySchema | undefined;
  readonly capability: string | undefined;
  readonly toolName?: string;
  readonly config: CerberusConfig;
  readonly resolvedHosts?: SsrfResolvedHosts;
  readonly skipDns?: boolean;
}): SsrfInspection {
  const preset = resolvePreset(input.config.policy);
  if (!ssrfProtectionEnabled(input.config.policy, preset)) {
    return { blocked: false };
  }
  const allowlist = input.config.policy?.ssrf?.allowlist;
  const dnsRequired = input.skipDns !== true && dnsCheckEnabled(input.config);
  for (const target of collectSsrfTargets(
    input.args,
    input.schema,
    input.capability,
    input.toolName,
  )) {
    const destinationTyped = targetIsDestinationTyped(target, input.args, input.schema);
    if (!destinationTyped && target.length > 4096 && !isSingleUrlCandidate(target)) {
      continue;
    }
    if (!destinationTyped && isContentProseExemption(target)) {
      continue;
    }
    const result = inspectResolvedTarget(target, allowlist, input.resolvedHosts, dnsRequired);
    if (result.blocked) {
      return result;
    }
  }
  return { blocked: false };
}

function hostnamesNeedingDns(
  args: Record<string, unknown>,
  schema: ToolPolicySchema | undefined,
  capability: string | undefined,
  allowlist: readonly string[] | undefined,
  toolName?: string,
): string[] {
  const hosts: string[] = [];
  for (const target of collectSsrfTargets(args, schema, capability, toolName)) {
    const parsed = parseTarget(target);
    if (parsed.scheme === 'data:' || parsed.host === undefined) {
      continue;
    }
    if (parsed.scheme !== undefined && !ALLOWED_SCHEMES.has(parsed.scheme)) {
      continue;
    }
    const host = normalizeHost(parsed.host);
    if (
      host.length === 0 ||
      allowlistMatches(host, allowlist) ||
      hostIsPrivateOrReserved(host) ||
      parseIpv4Address(host) !== undefined ||
      parseIpv6Hextets(host) !== undefined ||
      !looksLikeDnsHostname(host)
    ) {
      continue;
    }
    if (!hosts.includes(host)) {
      hosts.push(host);
    }
  }
  return hosts;
}

/** Resolve public hostnames when the optional DNS check is enabled. */
export async function resolveSsrfDnsHosts(input: {
  readonly args: Record<string, unknown>;
  readonly schema: ToolPolicySchema | undefined;
  readonly capability: string | undefined;
  readonly toolName?: string;
  readonly config: CerberusConfig;
}): Promise<SsrfResolvedHosts | undefined> {
  const preset = resolvePreset(input.config.policy);
  if (!ssrfProtectionEnabled(input.config.policy, preset) || !dnsCheckEnabled(input.config)) {
    return undefined;
  }
  const resolver = input.config.policy?.ssrf?.resolveHost;
  const timeoutMs = input.config.policy?.ssrf?.resolveTimeoutMs ?? DEFAULT_DNS_TIMEOUT_MS;
  const hosts = hostnamesNeedingDns(
    input.args,
    input.schema,
    input.capability,
    input.config.policy?.ssrf?.allowlist,
    input.toolName,
  );
  const resolved: Record<string, readonly string[]> = {};
  if (resolver === undefined) {
    for (const host of hosts) {
      resolved[host] = [];
    }
    return resolved;
  }
  for (const host of hosts) {
    try {
      const addresses = await withResolverTimeout(Promise.resolve(resolver(host)), timeoutMs);
      resolved[host] = addresses.map((entry) => entry.trim()).filter((entry) => entry.length > 0);
    } catch {
      resolved[host] = [];
    }
  }
  return resolved;
}

async function withResolverTimeout(
  pending: Promise<readonly string[]>,
  timeoutMs: number,
): Promise<readonly string[]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      pending,
      new Promise<readonly string[]>((_, reject) => {
        timer = setTimeout(() => {
          reject(new Error('SSRF DNS resolver timed out.'));
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}
