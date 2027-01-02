/**
 * Extract URL-bearing spans from an agent's final answer.
 *
 * Covers markdown images and links (including nested labels and
 * reference definitions), HTML resource attributes, CSS url(),
 * autolinks, and bare URLs.
 */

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
}

const BARE_URL_RE = /(?:https?:\/\/|data:|\/\/)[^\s"'<>\\)]+/gi;
const AUTOLINK_RE = /<((?:https?:\/\/|data:|\/\/)[^>\s]+)>/gi;
const CSS_URL_RE = /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi;
const HTML_TAG_RE = /<([a-zA-Z][\w:-]*)\b([^>]*)>/g;
const ATTR_RE =
  /\b(src|srcset|href|poster|data|cite|background)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
const REFERENCE_DEF_RE =
  /^[ \t]{0,3}\[([^\]]+)\]:[ \t]*([\s\S]*?)(?=\n[ \t]*\n|\n[ \t]{0,3}\[|$)/gm;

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

function overlaps(spans: readonly FinalOutputSpan[], start: number, end: number): boolean {
  return spans.some((span) => start < span.end && end > span.start);
}

function pushSpan(
  spans: FinalOutputSpan[],
  span: Omit<FinalOutputSpan, 'urls'> & { readonly urls?: readonly string[] },
): void {
  const urls = (span.urls ?? [span.url]).filter((url) => url.length > 0);
  if (urls.length === 0 || span.end <= span.start) {
    return;
  }
  if (overlaps(spans, span.start, span.end)) {
    return;
  }
  spans.push({ ...span, url: urls[0] ?? span.url, urls });
}

function skipWs(text: string, index: number): number {
  let cursor = index;
  while (cursor < text.length && /\s/u.test(text[cursor] ?? '')) {
    cursor += 1;
  }
  return cursor;
}

function parseMarkdownUnits(text: string, spans: FinalOutputSpan[]): void {
  let index = 0;
  while (index < text.length) {
    const image = text.startsWith('![', index);
    const link = !image && text[index] === '[';
    if (!image && !link) {
      index += 1;
      continue;
    }
    const open = image ? index + 1 : index;
    const labelEnd = findBalanced(text, open, '[', ']');
    if (labelEnd < 0) {
      index += 1;
      continue;
    }
    const afterLabel = skipWs(text, labelEnd + 1);
    if (text[afterLabel] !== '(') {
      index += 1;
      continue;
    }
    const close = findBalanced(text, afterLabel, '(', ')');
    if (close < 0) {
      index += 1;
      continue;
    }
    const label = text.slice(open + 1, labelEnd);
    const rawTarget = text.slice(afterLabel + 1, close).trim();
    const unwrapped =
      rawTarget.startsWith('<') && rawTarget.endsWith('>') ? rawTarget.slice(1, -1) : rawTarget;
    const url = collapseTarget(unwrapped.split(/\s+/u)[0] ?? unwrapped);
    const nested: FinalOutputSpan[] = [];
    parseMarkdownUnits(label, nested);
    const urls = [url, ...nested.flatMap((span) => [...span.urls])];
    pushSpan(spans, {
      start: index,
      end: close + 1,
      url,
      urls,
      kind: image ? 'markdown-image' : 'markdown-link',
      autoLoad: image || nested.some((span) => span.autoLoad),
      label,
    });
    index = close + 1;
  }
}

function parseReferenceDefs(text: string, spans: FinalOutputSpan[]): void {
  REFERENCE_DEF_RE.lastIndex = 0;
  for (const match of text.matchAll(REFERENCE_DEF_RE)) {
    const full = match[0] ?? '';
    const raw = (match[2] ?? '').trim();
    const url = collapseTarget(raw.split(/\s+/u)[0] ?? raw);
    const start = match.index ?? 0;
    pushSpan(spans, {
      start,
      end: start + full.length,
      url,
      kind: 'reference-def',
      autoLoad: false,
      label: match[1],
    });
  }
}

function srcsetUrls(value: string): string[] {
  return value
    .split(',')
    .map((part) => collapseTarget(part.trim().split(/\s+/u)[0] ?? ''))
    .filter((url) => url.length > 0);
}

function parseHtmlResources(text: string, spans: FinalOutputSpan[]): void {
  HTML_TAG_RE.lastIndex = 0;
  for (const match of text.matchAll(HTML_TAG_RE)) {
    const tag = (match[1] ?? '').toLowerCase();
    const attrs = match[2] ?? '';
    const start = match.index ?? 0;
    const end = start + (match[0] ?? '').length;
    ATTR_RE.lastIndex = 0;
    const urls: string[] = [];
    let autoLoad = AUTOLOAD_TAGS.has(tag);
    let image = tag === 'img';
    for (const attr of attrs.matchAll(ATTR_RE)) {
      const name = (attr[1] ?? '').toLowerCase();
      const value = attr[2] ?? attr[3] ?? attr[4] ?? '';
      const found = name === 'srcset' ? srcsetUrls(value) : [collapseTarget(value)];
      if (name === 'src' || name === 'srcset') {
        autoLoad = true;
      }
      if (name === 'srcset') {
        image = true;
      }
      for (const url of found) {
        if (url.length > 0 && !urls.includes(url)) {
          urls.push(url);
        }
      }
    }
    if (urls.length > 0) {
      pushSpan(spans, {
        start,
        end,
        url: urls[0] ?? '',
        urls,
        kind: image ? 'html-image' : 'html-resource',
        autoLoad,
      });
    }
  }
}

function parseCssUrls(text: string, spans: FinalOutputSpan[]): void {
  CSS_URL_RE.lastIndex = 0;
  for (const match of text.matchAll(CSS_URL_RE)) {
    const start = match.index ?? 0;
    pushSpan(spans, {
      start,
      end: start + (match[0] ?? '').length,
      url: collapseTarget(match[2] ?? ''),
      kind: 'css-url',
      autoLoad: true,
    });
  }
}

function parseAutolinks(text: string, spans: FinalOutputSpan[]): void {
  AUTOLINK_RE.lastIndex = 0;
  for (const match of text.matchAll(AUTOLINK_RE)) {
    const start = match.index ?? 0;
    pushSpan(spans, {
      start,
      end: start + (match[0] ?? '').length,
      url: match[1] ?? '',
      kind: 'autolink',
      autoLoad: false,
    });
  }
}

function parseBareUrls(text: string, spans: FinalOutputSpan[]): void {
  BARE_URL_RE.lastIndex = 0;
  for (const match of text.matchAll(BARE_URL_RE)) {
    const start = match.index ?? 0;
    const raw = match[0] ?? '';
    pushSpan(spans, {
      start,
      end: start + raw.length,
      url: raw.replace(/[.,;:]+$/u, ''),
      kind: 'bare-url',
      autoLoad: false,
    });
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
  return spans;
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

/**
 * Index of a trailing incomplete URL construct that must not be emitted
 * until more chunks arrive. Returns `text.length` when the buffer is safe.
 */
export function incompleteFinalOutputTail(text: string): number {
  if (text.length === 0) {
    return 0;
  }
  const candidates: number[] = [];
  const markdownImage = text.lastIndexOf('![');
  if (markdownImage >= 0) {
    const labelEnd = findBalanced(text, markdownImage + 1, '[', ']');
    if (labelEnd < 0) {
      candidates.push(markdownImage);
    } else if (markdownUnitIncomplete(text, labelEnd)) {
      candidates.push(markdownImage);
    }
  }
  const lastOpenBracket = text.lastIndexOf('[');
  if (lastOpenBracket >= 0 && (markdownImage < 0 || lastOpenBracket !== markdownImage + 1)) {
    const labelEnd = findBalanced(text, lastOpenBracket, '[', ']');
    if (labelEnd < 0) {
      candidates.push(lastOpenBracket);
    } else if (markdownUnitIncomplete(text, labelEnd)) {
      candidates.push(lastOpenBracket);
    }
  }
  const tagOpen = lastUnclosed(text, '<', '>');
  if (tagOpen >= 0) {
    candidates.push(tagOpen);
  }
  const cssOpen = text.toLowerCase().lastIndexOf('url(');
  if (cssOpen >= 0 && text.indexOf(')', cssOpen) < 0) {
    candidates.push(cssOpen);
  }
  const tail = /(?:https?:\/\/|https?:\/|https?:|http|data:|\/\/)[^\s"'<>\\)]*$/iu.exec(text);
  if (tail !== null && tail.index !== undefined) {
    candidates.push(tail.index);
  }
  const referenceDef = /(?:^|\n)[ \t]{0,3}\[[^\]]*\]?:?[^\n]*$/u.exec(text);
  if (referenceDef !== null && referenceDef.index !== undefined && /\]:/u.test(referenceDef[0])) {
    candidates.push(referenceDef.index + (referenceDef[0].startsWith('\n') ? 1 : 0));
  }
  const partialScheme = /(?:^|[\s"'<(])((?:h|ht|htt|http|https|data))$/iu.exec(text);
  if (partialScheme !== null && partialScheme.index !== undefined) {
    candidates.push(
      partialScheme.index + (partialScheme[0].length - (partialScheme[1] ?? '').length),
    );
  }
  if (candidates.length === 0) {
    return text.length;
  }
  return Math.min(...candidates);
}
