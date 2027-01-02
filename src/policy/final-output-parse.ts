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

const BARE_URL_RE = /(?:https?:[\s]*\/\/|data:[\s]*|\/\/)[^\s"'<>\\)]+/gi;
const AUTOLINK_RE = /<((?:https?:\/\/|data:|\/\/)[^>\s]+)>/gi;
const CSS_URL_RE = /url\(\s*(['"]?)([^'")]+)\1\s*\)/gi;
const ATTR_RE =
  /\b(src|srcset|href|poster|data|cite|background)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
const MAX_MARKDOWN_UNIT = 8_192;
const MAX_HTML_TAG = 8_192;
const MAX_BRACKET_DEPTH = 32;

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
  if (urls.length === 0 && span.kind !== 'markdown-image' && span.kind !== 'markdown-link') {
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
      if (/^[A-Za-z0-9._~:/?#[\]@!$&'()*+,;=%-]+$/u.test(next)) {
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

function parseHtmlResources(text: string, spans: FinalOutputSpan[]): void {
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
        if (url.length > 0) {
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
      url: collapseTarget(raw.replace(/[.,;:]+$/u, '')),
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
  const kept: FinalOutputSpan[] = [];
  let coveredUntil = -1;
  for (const span of spans) {
    if (span.start < coveredUntil) {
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
  const partialScheme =
    /(?:^|[\s"'<(])((?:h|ht|htt|http|https|d|da|dat|data|w|ww|www|www\.))$/iu.exec(text);
  if (partialScheme !== null && partialScheme.index !== undefined) {
    candidates.push(
      partialScheme.index + (partialScheme[0].length - (partialScheme[1] ?? '').length),
    );
  }
  if (/[/<&![(%]$/u.test(text)) {
    candidates.push(text.length - 1);
  }
  if (text.endsWith('//')) {
    candidates.push(text.length - 2);
  }
  if (candidates.length === 0) {
    return text.length;
  }
  return Math.min(...candidates);
}
