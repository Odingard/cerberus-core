/**
 * Extract URL-bearing spans from an agent's final answer.
 *
 * Covers markdown images and links (including nested labels and
 * reference definitions), HTML resource attributes, CSS url(),
 * autolinks, and bare URLs.
 */

import { domainToASCII } from 'node:url';
import { IANA_ROOT_ZONE_TLDS } from './iana-tlds.js';
import { parseIpv4Address } from './ssrf.js';

export type FinalOutputSpanKind =
  | 'markdown-image'
  | 'markdown-link'
  | 'reference-def'
  | 'html-image'
  | 'html-resource'
  | 'css-url'
  | 'autolink'
  | 'bare-url';

export interface FinalOutputSpan {
  readonly start: number;
  readonly end: number;
  readonly url: string;
  readonly urls: readonly string[];
  readonly kind: FinalOutputSpanKind;
  readonly autoLoad: boolean;
  readonly label?: string;
  /** HTML attribute values scanned for nested destinations and private data. */
  readonly texts?: readonly string[];
}

const URL_ATTRS = new Set([
  'src',
  'srcset',
  'href',
  'poster',
  'data',
  'cite',
  'background',
  'action',
  'formaction',
]);
const MAX_MARKDOWN_UNIT = 8_192;
const MAX_HTML_TAG = 8_192;
const MAX_BRACKET_DEPTH = 32;
const MAX_HTML_NEST = 3;

const AUTOLOAD_TAGS = new Set([
  'img',
  'iframe',
  'script',
  'source',
  'embed',
  'video',
  'audio',
  'image',
  'input',
  'track',
  'frame',
  'link',
  'object',
]);

function collapseTarget(url: string): string {
  return url.replace(/\s+/g, '').replace(/^<|>$/g, '');
}

/** Collapse internal whitespace, then drop an optional markdown title. */
export function normalizeMarkdownTarget(raw: string): string {
  let dest = raw.trim();
  if (dest.startsWith('<')) {
    const close = dest.indexOf('>');
    dest = close >= 0 ? dest.slice(1, close) : dest.slice(1);
  } else {
    const title = /\s+["']/.exec(dest);
    if (title?.index !== undefined) {
      dest = dest.slice(0, title.index);
    }
  }
  return dest.replace(/\s+/g, '');
}

function findClosingCapped(
  text: string,
  openIndex: number,
  open: string,
  close: string,
  cap: number,
): number {
  let depth = 0;
  const limit = Math.min(text.length, openIndex + cap);
  for (let index = openIndex; index < limit; index += 1) {
    const char = text[index];
    if (char === open) {
      depth += 1;
    } else if (char === close) {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
}

function findBalanced(text: string, openIndex: number, open: string, close: string): number {
  let depth = 0;
  for (let index = openIndex; index < text.length; index += 1) {
    const char = text[index];
    if (char === open) {
      depth += 1;
    } else if (char === close) {
      depth -= 1;
      if (depth === 0) {
        return index;
      }
    }
  }
  return -1;
}

function pushSpan(
  spans: FinalOutputSpan[],
  span: Omit<FinalOutputSpan, 'urls'> & { readonly urls?: readonly string[] },
): void {
  const source = span.urls ?? [span.url];
  const urls: string[] = [];
  for (const url of source) {
    if (url.length > 0) {
      urls.push(url);
    }
  }
  if (span.end <= span.start) {
    return;
  }
  const hasTexts = span.texts !== undefined && span.texts.length > 0;
  if (
    urls.length === 0 &&
    span.kind !== 'markdown-image' &&
    span.kind !== 'markdown-link' &&
    !hasTexts
  ) {
    return;
  }
  spans.push({ ...span, url: urls[0] ?? span.url, urls });
}

function isWs(char: string | undefined): boolean {
  return (
    char === ' ' ||
    char === '\t' ||
    char === '\n' ||
    char === '\r' ||
    char === '\f' ||
    char === '\v' ||
    char === '\u00a0' ||
    char === '\u2028' ||
    char === '\u2029'
  );
}

/** Tab, CR, LF, FF, VT, and line/paragraph separators. Ordinary spaces stay prose after an email. */
function isEmailOrphanGap(char: string | undefined): boolean {
  return (
    char === '\t' ||
    char === '\n' ||
    char === '\r' ||
    char === '\f' ||
    char === '\v' ||
    char === '\u2028' ||
    char === '\u2029'
  );
}

function skipWs(text: string, index: number): number {
  let cursor = index;
  while (cursor < text.length && isWs(text[cursor])) {
    cursor += 1;
  }
  return cursor;
}

function decodeHtmlEntities(value: string): string {
  return value
    .replace(/&#x([0-9a-f]+);/giu, (_match, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    )
    .replace(/&#(\d+);/gu, (_match, dec: string) => String.fromCharCode(Number.parseInt(dec, 10)))
    .replace(/&colon;/giu, ':')
    .replace(/&sol;/giu, '/')
    .replace(/&equals;/giu, '=')
    .replace(/&quest;/giu, '?')
    .replace(/&amp;/giu, '&');
}

function decodeUriOnce(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Decode percent-encoding and HTML entities in a bare destination token. */
export function decodeBareDestination(raw: string): string {
  let current = raw;
  for (let depth = 0; depth < 3; depth += 1) {
    const next = decodeHtmlEntities(decodeUriOnce(current));
    if (next === current) {
      break;
    }
    current = next;
  }
  return current;
}

const UNICODE_DOT_RE = /[\u3002\uFF0E\uFF61]/gu;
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
const LOCAL_HOST_NAMES = new Set(['localhost', 'intranet', 'localhost.localdomain']);

const DEFAULT_IGNORABLE_RE = /\p{Default_Ignorable_Code_Point}/gu;

/** NFKC, Unicode dots, default-ignorables, and backslash path separators. */
export function normalizeBareDestination(value: string): string {
  return value
    .normalize('NFKC')
    .replace(DEFAULT_IGNORABLE_RE, '')
    .replace(UNICODE_DOT_RE, '.')
    .replace(/\\/gu, '/');
}

function dottedIpv4Value(host: string): number | undefined {
  const parts = host.split('.');
  if (parts.length < 2 || parts.length > 4) {
    return undefined;
  }
  return parseIpv4Address(host);
}

function canonicalIpv4(host: string): string | undefined {
  const value =
    dottedIpv4Value(host) ?? (isNumericIpv4Host(host) ? parseIpv4Address(host) : undefined);
  if (value === undefined) {
    return undefined;
  }
  return `${(value >>> 24) & 255}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.${value & 255}`;
}

function isIpv4Host(host: string): boolean {
  return dottedIpv4Value(host) !== undefined;
}

function isNumericIpv4Host(host: string): boolean {
  if (/^\d{8,10}$/u.test(host)) {
    const value = Number(host);
    return Number.isSafeInteger(value) && value >= 0 && value <= 0xffff_ffff;
  }
  if (/^0x[0-9a-f]{1,8}$/iu.test(host)) {
    return true;
  }
  return /^0[0-7]{8,11}$/u.test(host);
}

function isBracketedIpv6Host(host: string): boolean {
  return /^\[[0-9a-f:.]+(?:%[\w.~-]+)?\]$/iu.test(host) && host.includes(':');
}

function stripIpv6Zone(host: string): string {
  return host.replace(/%[\w.~-]+(?=\]$)/u, '');
}

function isUnbracketedIpv6Host(host: string): boolean {
  return host.includes(':') && /^[0-9a-f:]+$/iu.test(host) && host.split(':').length >= 3;
}

function asciiHostName(host: string): string {
  const trimmed = host.replace(/\.+$/u, '');
  const ascii = domainToASCII(trimmed);
  return (ascii.length > 0 ? ascii : trimmed).toLowerCase();
}

function hostLabelAllowed(label: string): boolean {
  if (label.length === 0) {
    return false;
  }
  for (let index = 0; index < label.length; index += 1) {
    const code = label.charCodeAt(index);
    if (
      code <= 0x20 ||
      code === 0x23 ||
      code === 0x25 ||
      code === 0x2f ||
      code === 0x3a ||
      code === 0x3c ||
      code === 0x3e ||
      code === 0x3f ||
      code === 0x40 ||
      code === 0x5b ||
      code === 0x5c ||
      code === 0x5d ||
      code === 0x5e ||
      code === 0x7c
    ) {
      return false;
    }
  }
  return true;
}

function isDnsHost(host: string): boolean {
  const labels = asciiHostName(host).split('.');
  if (labels.length < 2) {
    return false;
  }
  const tld = labels[labels.length - 1] ?? '';
  if (!/^[a-z]{2,}$/u.test(tld) && !/^xn--[a-z0-9-]{1,59}$/u.test(tld)) {
    return false;
  }
  return labels.every((label) => hostLabelAllowed(label));
}

function isLocalDestinationName(host: string): boolean {
  const ascii = asciiHostName(host);
  return (
    LOCAL_HOST_NAMES.has(ascii) ||
    ascii.endsWith('.localhost') ||
    ascii.endsWith('.local') ||
    ascii.endsWith('.internal')
  );
}

function knownDestinationTld(tld: string): boolean {
  return (
    IANA_ROOT_ZONE_TLDS.has(tld) ||
    RESERVED_HOST_TLDS.has(tld) ||
    SPECIAL_USE_TLDS.has(tld) ||
    tld.startsWith('xn--')
  );
}

function isBarePublicHost(host: string): boolean {
  const ascii = asciiHostName(host);
  if (ascii === 'home.arpa' || ascii.endsWith('.home.arpa') || isLocalDestinationName(ascii)) {
    return ascii.includes('.') || LOCAL_HOST_NAMES.has(ascii);
  }
  const labels = ascii.split('.');
  if (labels.length < 2) {
    return false;
  }
  const tld = labels[labels.length - 1] ?? '';
  if (FILE_EXTENSION_TLDS.has(tld)) {
    return false;
  }
  return isDnsHost(ascii) && knownDestinationTld(tld);
}

function splitBareDestination(
  decoded: string,
): { readonly host: string; readonly rest: string; readonly userinfo: string } | undefined {
  let rest = decoded;
  let userinfo = '';
  const at = rest.indexOf('@');
  const firstSep = rest.search(/[/?#]/u);
  if (at > 0 && (firstSep < 0 || at < firstSep)) {
    userinfo = rest.slice(0, at + 1);
    rest = rest.slice(at + 1);
  }
  if (rest.startsWith('[')) {
    const close = rest.indexOf(']');
    if (close < 0) {
      return undefined;
    }
    const host = rest.slice(0, close + 1);
    const after = rest.slice(close + 1);
    if (
      after.length > 0 &&
      after[0] !== '/' &&
      after[0] !== '?' &&
      after[0] !== '#' &&
      after[0] !== ':'
    ) {
      return undefined;
    }
    return isBracketedIpv6Host(host) ? { host, rest: after, userinfo } : undefined;
  }
  const ipv6Host = rest.split('/')[0] ?? '';
  if (isUnbracketedIpv6Host(ipv6Host) && rest.includes('/')) {
    return { host: ipv6Host, rest: rest.slice(ipv6Host.length), userinfo };
  }
  let end = rest.length;
  for (let index = 0; index < rest.length; index += 1) {
    const char = rest[index];
    if (char === '/' || char === '?' || char === '#') {
      end = index;
      break;
    }
    if (char === ':') {
      const next = rest[index + 1];
      if (
        next === undefined ||
        next === '/' ||
        next === '?' ||
        next === '#' ||
        /^\d$/u.test(next)
      ) {
        end = index;
        break;
      }
    }
  }
  if (end <= 0) {
    return undefined;
  }
  return { host: rest.slice(0, end).replace(/\.+$/u, ''), rest: rest.slice(end), userinfo };
}

function hostLooksLikeDestination(host: string, hasSuffix: boolean): boolean {
  if (
    isIpv4Host(host) ||
    isNumericIpv4Host(host) ||
    isBracketedIpv6Host(host) ||
    isUnbracketedIpv6Host(host)
  ) {
    return hasSuffix;
  }
  if (hasSuffix) {
    return isDnsHost(host) || isLocalDestinationName(host);
  }
  return isBarePublicHost(host);
}

/** True when a decoded token is a scheme-less host, IP, or userinfo destination. */
export function looksLikeBareHostPath(value: string): boolean {
  const decoded = normalizeBareDestination(decodeBareDestination(value).trim());
  const parts = splitBareDestination(decoded);
  if (parts === undefined) {
    return false;
  }
  if (parts.userinfo.length > 0 && !userinfoHasDestinationSuffix(parts.rest)) {
    return false;
  }
  return hostLooksLikeDestination(parts.host, parts.rest.length > 0);
}

function userinfoHasDestinationSuffix(rest: string): boolean {
  return (
    rest.startsWith('/') ||
    rest.startsWith('\\') ||
    rest.startsWith('?') ||
    rest.startsWith('#') ||
    (rest.startsWith(':') && rest.length > 1 && !isWs(rest[1]))
  );
}

/** Convert a scheme-less destination into an https URL the classifier can parse. */
export function bareDestinationToUrl(value: string): string | undefined {
  const decoded = normalizeBareDestination(decodeBareDestination(value).trim());
  if (!looksLikeBareHostPath(decoded) && !decoded.toLowerCase().startsWith('www.')) {
    return undefined;
  }
  const parts = splitBareDestination(decoded);
  if (parts === undefined) {
    return decoded.toLowerCase().startsWith('www.') ? `https://${decoded}` : undefined;
  }
  let host = parts.host;
  const ipv4 = canonicalIpv4(host);
  if (ipv4 !== undefined) {
    host = ipv4;
  } else if (isBracketedIpv6Host(host)) {
    host = stripIpv6Zone(host);
  } else if (isUnbracketedIpv6Host(host)) {
    host = `[${host}]`;
  } else {
    host = asciiHostName(host);
  }
  return `https://${parts.userinfo}${host}${parts.rest}`;
}

function looksLikeDestination(value: string): boolean {
  const trimmed = normalizeBareDestination(decodeBareDestination(value).trim()).toLowerCase();
  return (
    trimmed.startsWith('http://') ||
    trimmed.startsWith('https://') ||
    trimmed.startsWith('data:') ||
    trimmed.startsWith('//') ||
    trimmed.startsWith('www.') ||
    looksLikeBareHostPath(trimmed)
  );
}

function appendUnique(urls: string[], url: string): void {
  if (url.length === 0) {
    return;
  }
  for (const existing of urls) {
    if (existing === url) {
      return;
    }
  }
  urls.push(url);
}

function takeNestedUrls(
  spans: FinalOutputSpan[],
  start: number,
  end: number,
): { readonly urls: string[]; readonly autoLoad: boolean } {
  const urls: string[] = [];
  let autoLoad = false;
  while (spans.length > 0) {
    const span = spans[spans.length - 1];
    if (span === undefined || span.start < start) {
      break;
    }
    if (span.end > end) {
      break;
    }
    for (const url of span.urls) {
      urls.push(url);
    }
    autoLoad = autoLoad || span.autoLoad;
    spans.pop();
  }
  return { urls, autoLoad };
}

function parseMarkdownUnits(text: string, spans: FinalOutputSpan[]): void {
  const stack: Array<{ start: number; image: boolean; labelStart: number }> = [];
  let index = 0;
  while (index < text.length) {
    if (text.startsWith('![', index)) {
      if (stack.length < MAX_BRACKET_DEPTH) {
        stack.push({ start: index, image: true, labelStart: index + 2 });
      }
      index += 2;
      continue;
    }
    if (text[index] === '[') {
      if (stack.length < MAX_BRACKET_DEPTH) {
        stack.push({ start: index, image: false, labelStart: index + 1 });
      }
      index += 1;
      continue;
    }
    if (text[index] === ']' && stack.length > 0) {
      const opener = stack.pop();
      if (opener === undefined) {
        index += 1;
        continue;
      }
      if (index - opener.start > MAX_MARKDOWN_UNIT) {
        pushSpan(spans, {
          start: opener.start,
          end: index + 1,
          url: '',
          kind: opener.image ? 'markdown-image' : 'markdown-link',
          autoLoad: opener.image,
          label: text.slice(opener.labelStart, index),
        });
        index += 1;
        continue;
      }
      const afterLabel = skipWs(text, index + 1);
      if (text[afterLabel] !== '(') {
        index += 1;
        continue;
      }
      const close = findClosingCapped(text, afterLabel, '(', ')', MAX_MARKDOWN_UNIT);
      if (close < 0) {
        const unsafeEnd = Math.min(text.length, afterLabel + MAX_MARKDOWN_UNIT);
        pushSpan(spans, {
          start: opener.start,
          end: unsafeEnd,
          url: normalizeMarkdownTarget(text.slice(afterLabel + 1, unsafeEnd)),
          kind: opener.image ? 'markdown-image' : 'markdown-link',
          autoLoad: opener.image,
          label: text.slice(opener.labelStart, index),
        });
        index = unsafeEnd;
        continue;
      }
      const label = text.slice(opener.labelStart, index);
      const url = normalizeMarkdownTarget(text.slice(afterLabel + 1, close));
      const nested = takeNestedUrls(spans, opener.start, close + 1);
      const urls: string[] = [];
      if (url.length > 0) {
        urls.push(url);
      }
      for (const nestedUrl of nested.urls) {
        urls.push(nestedUrl);
      }
      const labelSpans: FinalOutputSpan[] = [];
      parseBareUrls(label, labelSpans);
      for (const labelSpan of labelSpans) {
        for (const labelUrl of labelSpan.urls) {
          appendUnique(urls, labelUrl);
        }
      }
      pushSpan(spans, {
        start: opener.start,
        end: close + 1,
        url: urls[0] ?? url,
        urls: urls.length > 0 ? urls : [url],
        kind: opener.image ? 'markdown-image' : 'markdown-link',
        autoLoad: opener.image || nested.autoLoad,
        label,
      });
      index = close + 1;
      continue;
    }
    index += 1;
  }
  const firstOpen = stack[0];
  if (firstOpen !== undefined) {
    pushSpan(spans, {
      start: firstOpen.start,
      end: text.length,
      url: '',
      kind: firstOpen.image ? 'markdown-image' : 'markdown-link',
      autoLoad: firstOpen.image,
      label: text.slice(firstOpen.labelStart),
    });
  }
}

function parseReferenceDefs(text: string, spans: FinalOutputSpan[]): void {
  let lineStart = 0;
  while (lineStart < text.length) {
    let cursor = lineStart;
    let indent = 0;
    while (cursor < text.length && indent < 3 && (text[cursor] === ' ' || text[cursor] === '\t')) {
      cursor += 1;
      indent += 1;
    }
    if (text[cursor] !== '[') {
      const nextNl = text.indexOf('\n', lineStart);
      if (nextNl < 0) {
        break;
      }
      lineStart = nextNl + 1;
      continue;
    }
    const labelEnd = text.indexOf(']', cursor + 1);
    const lineEnd = text.indexOf('\n', lineStart);
    const end = lineEnd < 0 ? text.length : lineEnd;
    if (labelEnd < 0 || labelEnd >= end || text[labelEnd + 1] !== ':') {
      if (lineEnd < 0) {
        break;
      }
      lineStart = lineEnd + 1;
      continue;
    }
    let destStart = labelEnd + 2;
    while (destStart < end && (text[destStart] === ' ' || text[destStart] === '\t')) {
      destStart += 1;
    }
    let dest = text.slice(destStart, end);
    let defEnd = end;
    if (lineEnd >= 0) {
      const nextStart = lineEnd + 1;
      const nextNl = text.indexOf('\n', nextStart);
      const nextEnd = nextNl < 0 ? text.length : nextNl;
      const next = text.slice(nextStart, nextEnd).trim();
      if (next.length > 0 && isReferenceContinuation(next)) {
        dest = `${dest}${next}`;
        defEnd = nextEnd;
      }
    }
    pushSpan(spans, {
      start: lineStart,
      end: defEnd,
      url: normalizeMarkdownTarget(dest),
      kind: 'reference-def',
      autoLoad: false,
      label: text.slice(cursor + 1, labelEnd),
    });
    if (defEnd >= text.length) {
      break;
    }
    lineStart = text[defEnd] === '\n' ? defEnd + 1 : defEnd + 1;
  }
}

function isReferenceContinuation(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const char = value[index] ?? '';
    if (!/[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]/u.test(char)) {
      return false;
    }
  }
  return true;
}

function srcsetUrls(value: string): string[] {
  const urls: string[] = [];
  for (const part of value.split(',')) {
    const url = collapseTarget(part.trim().split(/\s+/u)[0] ?? '');
    if (url.length > 0) {
      urls.push(url);
    }
  }
  return urls;
}

interface HtmlAttribute {
  readonly name: string;
  readonly value: string;
}

function parseHtmlAttributes(attrs: string): HtmlAttribute[] {
  const found: HtmlAttribute[] = [];
  let index = 0;
  while (index < attrs.length) {
    while (index < attrs.length && isWs(attrs[index])) {
      index += 1;
    }
    if (index >= attrs.length) {
      break;
    }
    const nameStart = index;
    while (
      index < attrs.length &&
      attrs[index] !== '=' &&
      !isWs(attrs[index]) &&
      attrs[index] !== '/'
    ) {
      index += 1;
    }
    const name = attrs.slice(nameStart, index).toLowerCase();
    while (index < attrs.length && isWs(attrs[index])) {
      index += 1;
    }
    if (attrs[index] !== '=') {
      if (name.length > 0) {
        found.push({ name, value: '' });
      } else {
        index += 1;
      }
      continue;
    }
    index += 1;
    while (index < attrs.length && isWs(attrs[index])) {
      index += 1;
    }
    const quote = attrs[index];
    let value = '';
    if (quote === '"' || quote === "'") {
      index += 1;
      const valueStart = index;
      while (index < attrs.length && attrs[index] !== quote) {
        index += 1;
      }
      value = attrs.slice(valueStart, index);
      if (attrs[index] === quote) {
        index += 1;
      }
    } else {
      const valueStart = index;
      while (index < attrs.length && !isWs(attrs[index])) {
        index += 1;
      }
      value = attrs.slice(valueStart, index);
    }
    if (name.length > 0) {
      found.push({ name, value });
    }
  }
  return found;
}

function collectNestedFromText(text: string, urls: string[], depth: number): { autoLoad: boolean } {
  const nested: FinalOutputSpan[] = [];
  parseMarkdownUnits(text, nested);
  parseReferenceDefs(text, nested);
  parseCssUrls(text, nested);
  parseAutolinks(text, nested);
  parseBareUrls(text, nested);
  if (depth < MAX_HTML_NEST) {
    parseHtmlResources(text, nested, depth + 1);
  }
  let autoLoad = false;
  for (const span of nested) {
    autoLoad = autoLoad || span.autoLoad;
    for (const url of span.urls) {
      appendUnique(urls, url);
    }
  }
  return { autoLoad };
}

function parseHtmlResources(text: string, spans: FinalOutputSpan[], depth = 0): void {
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const start = text.indexOf('<', searchFrom);
    if (start < 0) {
      break;
    }
    const limit = Math.min(text.length, start + MAX_HTML_TAG);
    let end = -1;
    for (let index = start + 1; index < limit; index += 1) {
      if (text[index] === '>') {
        end = index + 1;
        break;
      }
    }
    if (end < 0) {
      searchFrom = limit;
      continue;
    }
    const raw = text.slice(start, end);
    const tagMatch = /^<([a-zA-Z][\w:-]*)\b([^>]*)>$/u.exec(raw);
    searchFrom = end;
    if (tagMatch === null) {
      continue;
    }
    const tag = (tagMatch[1] ?? '').toLowerCase();
    const attrs = tagMatch[2] ?? '';
    const urls: string[] = [];
    const texts: string[] = [];
    let autoLoad = AUTOLOAD_TAGS.has(tag);
    let image = tag === 'img';
    for (const attr of parseHtmlAttributes(attrs)) {
      if (attr.value.length > 0) {
        texts.push(attr.value);
      }
      if (attr.name === 'srcset') {
        for (const url of srcsetUrls(attr.value)) {
          appendUnique(urls, url);
        }
        autoLoad = true;
        image = true;
      } else if (URL_ATTRS.has(attr.name)) {
        appendUnique(urls, collapseTarget(attr.value));
        if (attr.name === 'src') {
          autoLoad = true;
        }
      } else if (looksLikeDestination(attr.value)) {
        appendUnique(urls, collapseTarget(attr.value));
      }
      if (attr.value.length > 0) {
        const nestedBare: FinalOutputSpan[] = [];
        parseBareUrls(attr.value, nestedBare);
        for (const nested of nestedBare) {
          for (const url of nested.urls) {
            appendUnique(urls, url);
          }
          autoLoad = autoLoad || nested.autoLoad;
        }
      }
      if (
        attr.value.length > 0 &&
        (attr.value.includes('[') ||
          attr.value.includes('<') ||
          attr.value.toLowerCase().includes('url('))
      ) {
        const nested = collectNestedFromText(attr.value, urls, depth);
        autoLoad = autoLoad || nested.autoLoad;
      }
    }
    if (urls.length > 0 || texts.length > 0) {
      pushSpan(spans, {
        start,
        end,
        url: urls[0] ?? '',
        urls,
        kind: image ? 'html-image' : 'html-resource',
        autoLoad,
        texts,
      });
    }
  }
}

function isUrlStop(char: string | undefined): boolean {
  return (
    char === undefined ||
    char === '"' ||
    char === "'" ||
    char === '<' ||
    char === '>' ||
    char === ')' ||
    char === '(' ||
    isWs(char)
  );
}

function startsWithIgnoreCase(text: string, index: number, token: string): boolean {
  if (index + token.length > text.length) {
    return false;
  }
  for (let offset = 0; offset < token.length; offset += 1) {
    const left = text[index + offset];
    const right = token[offset];
    if (left === undefined || right === undefined) {
      return false;
    }
    if (left.toLowerCase() !== right.toLowerCase()) {
      return false;
    }
  }
  return true;
}

function parseCssUrls(text: string, spans: FinalOutputSpan[]): void {
  let index = 0;
  while (index < text.length) {
    if (!startsWithIgnoreCase(text, index, 'url(')) {
      index += 1;
      continue;
    }
    const start = index;
    const limit = Math.min(text.length, start + MAX_HTML_TAG);
    let cursor = start + 4;
    while (cursor < limit && isWs(text[cursor])) {
      cursor += 1;
    }
    const quote = text[cursor];
    let urlStart = cursor;
    let urlEnd = cursor;
    if (quote === '"' || quote === "'") {
      cursor += 1;
      urlStart = cursor;
      while (cursor < limit && text[cursor] !== quote) {
        cursor += 1;
      }
      urlEnd = cursor;
      if (text[cursor] !== quote) {
        index = Math.max(start + 4, cursor);
        continue;
      }
      cursor += 1;
    } else {
      while (
        cursor < limit &&
        text[cursor] !== ')' &&
        text[cursor] !== '"' &&
        text[cursor] !== "'"
      ) {
        cursor += 1;
      }
      urlEnd = cursor;
    }
    while (cursor < limit && isWs(text[cursor])) {
      cursor += 1;
    }
    if (text[cursor] !== ')' || urlEnd <= urlStart) {
      index = Math.max(start + 4, cursor);
      continue;
    }
    pushSpan(spans, {
      start,
      end: cursor + 1,
      url: collapseTarget(text.slice(urlStart, urlEnd)),
      kind: 'css-url',
      autoLoad: true,
    });
    index = cursor + 1;
  }
}

function parseAutolinks(text: string, spans: FinalOutputSpan[]): void {
  let index = 0;
  while (index < text.length) {
    if (text[index] !== '<') {
      index += 1;
      continue;
    }
    const start = index;
    const body = start + 1;
    const isAuto =
      startsWithIgnoreCase(text, body, 'https://') ||
      startsWithIgnoreCase(text, body, 'http://') ||
      startsWithIgnoreCase(text, body, 'data:') ||
      text.startsWith('//', body);
    if (!isAuto) {
      index += 1;
      continue;
    }
    const limit = Math.min(text.length, start + MAX_HTML_TAG);
    let cursor = body;
    while (cursor < limit && text[cursor] !== '>' && !isWs(text[cursor])) {
      cursor += 1;
    }
    if (text[cursor] !== '>' || cursor === body) {
      index = Math.max(start + 1, cursor);
      continue;
    }
    pushSpan(spans, {
      start,
      end: cursor + 1,
      url: text.slice(body, cursor),
      kind: 'autolink',
      autoLoad: false,
    });
    index = cursor + 1;
  }
}

function atTokenBoundary(text: string, index: number): boolean {
  if (index === 0) {
    return true;
  }
  const prev = text.charCodeAt(index - 1);
  if (prev < 128) {
    return !(
      (prev >= 48 && prev <= 57) ||
      (prev >= 65 && prev <= 90) ||
      (prev >= 97 && prev <= 122)
    );
  }
  return !/[\p{L}\p{N}]/u.test(text[index - 1] ?? '');
}

function looksLikeEncodedScheme(text: string, index: number): boolean {
  const first = text[index];
  if (first === '%') {
    return (
      atTokenBoundary(text, index) &&
      (startsWithIgnoreCase(text, index, '%2f%2f') || startsWithIgnoreCase(text, index, '%252f'))
    );
  }
  if (first === '&') {
    return (
      atTokenBoundary(text, index) &&
      (startsWithIgnoreCase(text, index, '&#') ||
        startsWithIgnoreCase(text, index, '&colon') ||
        startsWithIgnoreCase(text, index, '&sol'))
    );
  }
  if (!atTokenBoundary(text, index)) {
    return false;
  }
  if (
    (startsWithIgnoreCase(text, index, 'https') || startsWithIgnoreCase(text, index, 'http')) &&
    (text[index + 4] === '%' ||
      text[index + 4] === '&' ||
      text[index + 5] === '%' ||
      text[index + 5] === '&')
  ) {
    return true;
  }
  return (
    startsWithIgnoreCase(text, index, 'www') && (text[index + 3] === '%' || text[index + 3] === '&')
  );
}

interface BareUrlMatch {
  readonly end: number;
  readonly skipTo: number;
}

function nextUrlStart(text: string, index: number, scannedTo: number): number {
  const limit = Math.min(text.length, Math.max(index + 1, scannedTo));
  for (let cursor = index + 1; cursor < limit; cursor += 1) {
    if (
      startsWithIgnoreCase(text, cursor, 'https:') ||
      startsWithIgnoreCase(text, cursor, 'http:') ||
      startsWithIgnoreCase(text, cursor, 'data:') ||
      startsWithIgnoreCase(text, cursor, 'www.') ||
      text.startsWith('//', cursor) ||
      looksLikeEncodedScheme(text, cursor)
    ) {
      return cursor;
    }
    const prev = text[cursor - 1];
    if (
      (prev === ';' ||
        prev === '=' ||
        prev === ']' ||
        prev === ')' ||
        prev === '"' ||
        prev === "'" ||
        isWs(prev)) &&
      (/[\p{L}\p{N}]/u.test(text[cursor] ?? '') || text[cursor] === '[')
    ) {
      return cursor;
    }
  }
  return Math.max(index + 1, scannedTo);
}

function scanToken(text: string, index: number): number {
  const limit = Math.min(text.length, index + MAX_MARKDOWN_UNIT);
  let cursor = index;
  while (cursor < limit && !isUrlStop(text[cursor])) {
    cursor += 1;
  }
  return cursor;
}

function decodedLooksLikeUrl(decoded: string): boolean {
  const lower = decoded.toLowerCase();
  return (
    lower.startsWith('http://') ||
    lower.startsWith('https://') ||
    lower.startsWith('data:') ||
    lower.startsWith('//') ||
    lower.startsWith('www.') ||
    looksLikeBareHostPath(decoded)
  );
}

function matchBareUrl(text: string, index: number): BareUrlMatch {
  let cursor = index;
  if (startsWithIgnoreCase(text, cursor, 'https:') || startsWithIgnoreCase(text, cursor, 'http:')) {
    cursor += startsWithIgnoreCase(text, cursor, 'https:') ? 6 : 5;
    while (cursor < text.length && isWs(text[cursor])) {
      cursor += 1;
    }
    if (!text.startsWith('//', cursor)) {
      return { end: -1, skipTo: index + 1 };
    }
    cursor += 2;
  } else if (startsWithIgnoreCase(text, cursor, 'data:')) {
    cursor += 5;
    while (cursor < text.length && isWs(text[cursor])) {
      cursor += 1;
    }
  } else if (text.startsWith('//', cursor)) {
    const prev = index > 0 ? text[index - 1] : undefined;
    if (prev === ':' || prev === '/') {
      return { end: -1, skipTo: index + 1 };
    }
    cursor += 2;
  } else if (startsWithIgnoreCase(text, cursor, 'www.') && atTokenBoundary(text, index)) {
    cursor += 4;
  } else if (looksLikeEncodedScheme(text, index)) {
    cursor = scanToken(text, index);
    const decoded = decodeBareDestination(text.slice(index, cursor));
    if (decodedLooksLikeUrl(decoded)) {
      return { end: cursor > index ? cursor : -1, skipTo: cursor };
    }
    return { end: -1, skipTo: Math.max(index + 1, cursor) };
  } else if (
    atTokenBoundary(text, index) &&
    (/[\p{L}\p{N}]/u.test(text[index] ?? '') || text[index] === '[')
  ) {
    cursor = scanToken(text, index);
    if (looksLikeBareHostPath(text.slice(index, cursor))) {
      return { end: cursor > index ? cursor : -1, skipTo: cursor };
    }
    return { end: -1, skipTo: nextUrlStart(text, index, cursor) };
  } else {
    return { end: -1, skipTo: index + 1 };
  }
  const bodyStart = cursor;
  const limit = Math.min(text.length, index + MAX_MARKDOWN_UNIT);
  while (cursor < limit && !isUrlStop(text[cursor])) {
    cursor += 1;
  }
  if (cursor > bodyStart) {
    return { end: cursor, skipTo: cursor };
  }
  return { end: -1, skipTo: index + 1 };
}

function bareIpv4Token(raw: string): boolean {
  const decoded = normalizeBareDestination(decodeBareDestination(raw).trim());
  return isIpv4Host(decoded) || isNumericIpv4Host(decoded);
}

function bareUserinfoHost(raw: string): boolean {
  const decoded = normalizeBareDestination(decodeBareDestination(raw).trim());
  const parts = splitBareDestination(decoded);
  if (parts === undefined || parts.userinfo.length === 0 || parts.rest.length > 0) {
    return false;
  }
  return hostLooksLikeDestination(parts.host, true) || isBarePublicHost(parts.host);
}

function orphanDestinationEnd(
  text: string,
  from: number,
  gap: (char: string | undefined) => boolean = isWs,
): number {
  let index = from;
  while (index < text.length && gap(text[index])) {
    index += 1;
  }
  const start = text[index];
  if (start !== '/' && start !== '?' && start !== '#') {
    return from;
  }
  while (index < text.length && !gap(text[index])) {
    index += 1;
  }
  return index;
}

function parseBareUrls(text: string, spans: FinalOutputSpan[]): void {
  let index = 0;
  let scannedUntil = 0;
  while (index < text.length) {
    const first = text[index];
    if (first === '%' && !looksLikeEncodedScheme(text, index)) {
      index += 1;
      continue;
    }
    if (first === '&' && !looksLikeEncodedScheme(text, index)) {
      index += 1;
      continue;
    }
    const match = matchBareUrl(text, index);
    if (match.end < 0) {
      const firstCode = text.charCodeAt(index);
      const maybeHost =
        index >= scannedUntil &&
        atTokenBoundary(text, index) &&
        ((firstCode >= 48 && firstCode <= 57) ||
          (firstCode >= 65 && firstCode <= 90) ||
          (firstCode >= 97 && firstCode <= 122));
      const tokenEnd = maybeHost ? scanToken(text, index) : index;
      if (maybeHost) {
        scannedUntil = tokenEnd;
      }
      const token = maybeHost ? text.slice(index, tokenEnd) : '';
      const emailHost = token.includes('@') && bareUserinfoHost(token);
      const pathEnd = maybeHost
        ? orphanDestinationEnd(text, tokenEnd, emailHost ? isEmailOrphanGap : isWs)
        : index;
      if (
        maybeHost &&
        tokenEnd > index &&
        pathEnd > tokenEnd &&
        (bareIpv4Token(token) || emailHost)
      ) {
        pushSpan(spans, {
          start: index,
          end: pathEnd,
          url: collapseTarget(
            `${decodeBareDestination(token)}${text.slice(tokenEnd, pathEnd).trim()}`,
          ),
          kind: 'bare-url',
          autoLoad: false,
        });
        index = pathEnd;
        continue;
      }
      index = Math.max(index + 1, match.skipTo);
      continue;
    }
    const raw = text.slice(index, match.end);
    pushSpan(spans, {
      start: index,
      end: match.end,
      url: collapseTarget(decodeBareDestination(raw.replace(/[.,;:]+$/u, ''))),
      kind: 'bare-url',
      autoLoad: false,
    });
    index = match.end;
  }
}

/** Parse every URL-bearing construct in a final answer, earliest first. */
export function parseFinalOutputSpans(text: string): FinalOutputSpan[] {
  const spans: FinalOutputSpan[] = [];
  parseMarkdownUnits(text, spans);
  parseReferenceDefs(text, spans);
  parseHtmlResources(text, spans);
  parseCssUrls(text, spans);
  parseAutolinks(text, spans);
  parseBareUrls(text, spans);
  spans.sort((left, right) => left.start - right.start || right.end - left.end);
  const kept: FinalOutputSpan[] = [];
  let coveredUntil = -1;
  for (const span of spans) {
    if (span.start < coveredUntil) {
      if (span.end <= coveredUntil) {
        kept.push(span);
      }
      continue;
    }
    kept.push(span);
    coveredUntil = span.end;
  }
  return kept;
}

function markdownUnitIncomplete(text: string, labelEnd: number): boolean {
  const after = skipWs(text, labelEnd + 1);
  if (after >= text.length) {
    return true;
  }
  if (text[after] === '(') {
    return findBalanced(text, after, '(', ')') < 0;
  }
  if (text[after] === '[') {
    return findBalanced(text, after, '[', ']') < 0;
  }
  return false;
}

function lastUnclosed(text: string, open: string, close: string): number {
  const openAt = text.lastIndexOf(open);
  if (openAt < 0) {
    return -1;
  }
  const closeAt = text.lastIndexOf(close);
  return closeAt < openAt ? openAt : -1;
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function previousCodePointStart(text: string, end: number): number {
  if (end <= 0) {
    return 0;
  }
  const last = text.charCodeAt(end - 1);
  if (isLowSurrogate(last) && end >= 2 && isHighSurrogate(text.charCodeAt(end - 2))) {
    return end - 2;
  }
  return end - 1;
}

function isDefaultIgnorableSlice(text: string, start: number, end: number): boolean {
  const code = text.codePointAt(start);
  if (code === undefined || start >= end) {
    return false;
  }
  const width = code > 0xffff ? 2 : 1;
  if (start + width !== end) {
    return false;
  }
  return /\p{Default_Ignorable_Code_Point}/u.test(String.fromCodePoint(code));
}

function stripTrailingDefaultIgnorables(text: string): string {
  let end = text.length;
  if (end > 0 && isHighSurrogate(text.charCodeAt(end - 1))) {
    end -= 1;
  }
  while (end > 0) {
    const start = previousCodePointStart(text, end);
    if (!isDefaultIgnorableSlice(text, start, end)) {
      break;
    }
    end = start;
  }
  return end === text.length ? text : text.slice(0, end);
}

/** Index of a trailing lone high surrogate, or `text.length` when the tail is whole. */
export function incompleteSurrogateTail(text: string): number {
  if (text.length === 0) {
    return 0;
  }
  return isHighSurrogate(text.charCodeAt(text.length - 1)) ? text.length - 1 : text.length;
}

/** Hold a trailing label that may still become a scheme-less host/path URL. */
export function incompleteBareHostTail(text: string): number {
  const core = stripTrailingDefaultIgnorables(text);
  const match =
    /(?:^|[\s"'<(])((?:[\p{L}\p{N}\p{Default_Ignorable_Code_Point}._~:/?#[\]!$&'()*+,;=%\\@。．｡-]|&#\d*;?|&#x[0-9a-f]*;?)+(?:[ \t\r\n\v\f\u00a0\u2028\u2029]+(?:[/?#][^\s]*)?)?|[ \t\r\n\v\f\u00a0\u2028\u2029]+[/?#][^\s]*)$/iu.exec(
      core,
    );
  if (match === null || match.index === undefined) {
    return core.length < text.length ? core.length : text.length;
  }
  const token = match[1] ?? '';
  if (token.length === 0) {
    return core.length < text.length ? core.length : text.length;
  }
  return match.index + (match[0].length - token.length);
}

/**
 * Index of a trailing incomplete URL construct that must not be emitted
 * until more chunks arrive. Returns `text.length` when the buffer is safe.
 */
export function incompleteFinalOutputTail(text: string): number {
  if (text.length === 0) {
    return 0;
  }
  const scan = stripTrailingDefaultIgnorables(text);
  const candidates: number[] = [];
  const markdownImage = scan.lastIndexOf('![');
  if (markdownImage >= 0) {
    const labelEnd = findBalanced(scan, markdownImage + 1, '[', ']');
    if (labelEnd < 0) {
      candidates.push(markdownImage);
    } else if (markdownUnitIncomplete(scan, labelEnd)) {
      candidates.push(markdownImage);
    }
  }
  const lastOpenBracket = scan.lastIndexOf('[');
  if (lastOpenBracket >= 0 && (markdownImage < 0 || lastOpenBracket !== markdownImage + 1)) {
    const labelEnd = findBalanced(scan, lastOpenBracket, '[', ']');
    if (labelEnd < 0) {
      candidates.push(lastOpenBracket);
    } else if (markdownUnitIncomplete(scan, labelEnd)) {
      candidates.push(lastOpenBracket);
    }
  }
  const tagOpen = lastUnclosed(scan, '<', '>');
  if (tagOpen >= 0) {
    candidates.push(tagOpen);
  }
  const cssOpen = scan.toLowerCase().lastIndexOf('url(');
  if (cssOpen >= 0 && scan.indexOf(')', cssOpen) < 0) {
    candidates.push(cssOpen);
  }
  const tail = /(?:https?:\/\/|https?:\/|https?:|http|data:|\/\/)[^\s"'<>\\)]*$/iu.exec(scan);
  if (tail !== null && tail.index !== undefined) {
    candidates.push(tail.index);
  }
  const wwwTail = /(?:^|[\s"'<(])(www\.[^\s"'<>\\)]*)$/iu.exec(scan);
  if (wwwTail !== null && wwwTail.index !== undefined) {
    candidates.push(wwwTail.index + (wwwTail[0].length - (wwwTail[1] ?? '').length));
  }
  const hostPathTail =
    /(?:^|[\s"'<(])((?:[\p{L}\p{N}\p{Default_Ignorable_Code_Point}=_+-]+(?:[.\u3002\uFF0E\uFF61][\p{L}\p{N}\p{Default_Ignorable_Code_Point}=_+-]+)+\.?|(?:[a-z0-9-]+%2e)+[a-z0-9-]+|(?:\d{1,3}|0x[0-9a-f]+|0[0-7]+)(?:\.(?:\d{1,3}|0x[0-9a-f]+|0[0-7]+)){1,3}|localhost|intranet)(?::\d*)?(?:[\\/?#][^\s"'<>)]*)?|\[[0-9a-f:.]*(?:\](?::\d*)?(?:[\\/?#][^\s"'<>)]*)?)?)$/iu.exec(
      scan,
    );
  if (hostPathTail !== null && hostPathTail.index !== undefined) {
    candidates.push(hostPathTail.index + (hostPathTail[0].length - (hostPathTail[1] ?? '').length));
  }
  const encodedTail =
    /(?:https?(?:%|&#|&colon)|%2[fF]|%252[fF]|&#x?0*2f;|&sol;)[^\s"'<>\\)]*$/iu.exec(scan);
  if (encodedTail !== null && encodedTail.index !== undefined) {
    candidates.push(encodedTail.index);
  }
  const encodedToken = /(?:^|[\s"'<(=\]])((?:[A-Za-z0-9+/_-]{8,}={0,2}|[0-9a-fA-F]{8,}))$/u.exec(
    scan,
  );
  if (
    encodedToken !== null &&
    encodedToken.index !== undefined &&
    /[0-9+/=]/u.test(encodedToken[1] ?? '')
  ) {
    candidates.push(encodedToken.index + (encodedToken[0].length - (encodedToken[1] ?? '').length));
  }
  const referenceDef = /(?:^|\n)[ \t]{0,3}\[[^\]]*\]?:?[^\n]*$/u.exec(scan);
  if (referenceDef !== null && referenceDef.index !== undefined && /\]:/u.test(referenceDef[0])) {
    candidates.push(referenceDef.index + (referenceDef[0].startsWith('\n') ? 1 : 0));
  }
  const partialScheme =
    /(?:^|[\s"'<(])((?:h|ht|htt|http|https|d|da|dat|data|w|ww|www|www\.))$/iu.exec(scan);
  if (partialScheme !== null && partialScheme.index !== undefined) {
    candidates.push(
      partialScheme.index + (partialScheme[0].length - (partialScheme[1] ?? '').length),
    );
  }
  if (/[/<&![(%]$/u.test(scan)) {
    candidates.push(scan.length - 1);
  }
  if (scan.endsWith('//')) {
    candidates.push(scan.length - 2);
  }
  if (candidates.length === 0) {
    return scan.length;
  }
  return Math.min(...candidates);
}
