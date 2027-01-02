/**
 * Bounded content canonicalization for quarantine matching.
 *
 * Provenance and ancestry are the primary guarantee. This matcher catches
 * common encodings and obfuscations of a designated record after session
 * reset, when observed-read carry is gone.
 */

import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

export const MAX_DECODE_LAYERS = 8;
export const MAX_JSON_DEPTH = 64;
export const MAX_JSON_WALK_BYTES = 2 * 1024 * 1024;
export const MAX_DECODE_BYTES = 256 * 1024;
export const MAX_DECODE_NODES = 128;
export const MAX_DECODE_TOTAL_BYTES = 1024 * 1024;
export const MAX_WRITE_DECODED_BYTES = 8 * 1024 * 1024;
export const MAX_WRITE_DECODE_MS = 15000;
export const DECODE_CHUNK_BYTES = 64 * 1024;
export const MIN_ENCODED_RUN = 24;
export const SHINGLE_SIZE = 12;
export const PAYLOAD_CONTAINMENT = 0.5;
export const CANDIDATE_CONTAINMENT = 0.75;
export const MIN_CANDIDATE_CHARS = 20;
export const MIN_SHARED_SHINGLES = 6;

const ZERO_WIDTH = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

/** Common TR39-style confusables folded toward a Latin skeleton. */
const CONFUSABLES: Readonly<Record<string, string>> = {
  а: 'a',
  е: 'e',
  о: 'o',
  р: 'p',
  с: 'c',
  у: 'y',
  х: 'x',
  і: 'i',
  ј: 'j',
  ѕ: 's',
  һ: 'h',
  ԁ: 'd',
  ԛ: 'q',
  ԝ: 'w',
  ё: 'e',
  Α: 'A',
  Β: 'B',
  Ε: 'E',
  Ζ: 'Z',
  Η: 'H',
  Ι: 'I',
  Κ: 'K',
  Μ: 'M',
  Ν: 'N',
  Ο: 'O',
  Ρ: 'P',
  Τ: 'T',
  Υ: 'Y',
  Χ: 'X',
  α: 'a',
  β: 'b',
  ε: 'e',
  ι: 'i',
  κ: 'k',
  ν: 'v',
  ο: 'o',
  ρ: 'p',
  τ: 't',
  υ: 'u',
  χ: 'x',
  А: 'A',
  В: 'B',
  Е: 'E',
  К: 'K',
  М: 'M',
  Н: 'H',
  О: 'O',
  Р: 'P',
  С: 'C',
  Т: 'T',
  Х: 'X',
  І: 'I',
  Ј: 'J',
  Ѕ: 'S',
};

export interface CanonicalForms {
  readonly forms: readonly string[];
  readonly bomb: boolean;
}

interface DecodeNode {
  readonly bytes: Buffer;
  readonly depth: number;
}

function rot13(value: string): string {
  return value.replace(/[A-Za-z]/g, (char) => {
    const base = char <= 'Z' ? 65 : 97;
    return String.fromCharCode(((char.charCodeAt(0) - base + 13) % 26) + base);
  });
}

function foldConfusables(value: string): string {
  let out = '';
  for (const char of value) {
    out += CONFUSABLES[char] ?? char;
  }
  return out;
}

function foldLeet(value: string, oneAs: 'i' | 'l'): string {
  return value
    .replace(/0/g, 'o')
    .replace(/1/g, oneAs)
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
    .replace(/\$/g, 's');
}

function finishCanonical(value: string): string {
  return value.replace(/[^\p{L}\p{N}]+/gu, '').toLocaleLowerCase('en-US');
}

/** NFKC, confusable skeleton, strip zero-width/non-alphanumerics, then casefold. */
export function canonicalizeText(value: string): string {
  const normalized = foldConfusables(value.normalize('NFKC')).replace(ZERO_WIDTH, '');
  return finishCanonical(normalized);
}

function canonicalizeLeet(value: string, oneAs: 'i' | 'l'): string {
  const normalized = foldConfusables(value.normalize('NFKC')).replace(ZERO_WIDTH, '');
  return finishCanonical(foldLeet(normalized, oneAs));
}

function looksLikeText(bytes: Buffer): string | undefined {
  if (bytes.length === 0 || bytes.length > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  const text = bytes.toString('utf8');
  if (text.includes('\uFFFD')) {
    return undefined;
  }
  let printable = 0;
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code === 9 || code === 10 || code === 13 || code >= 32) {
      printable += 1;
    }
  }
  if (printable / text.length < 0.85) {
    return undefined;
  }
  return text;
}

function isGzip(bytes: Buffer): boolean {
  return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

function isZlib(bytes: Buffer): boolean {
  return bytes.length >= 2 && bytes[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(bytes[1] ?? 0);
}

function tryDecompress(bytes: Buffer): Buffer[] {
  const out: Buffer[] = [];
  const attempt = (fn: () => Buffer): void => {
    try {
      const decoded = fn();
      if (decoded.length > MAX_WRITE_DECODED_BYTES) {
        throw new Error('decode-bomb');
      }
      if (decoded.length > 0) {
        out.push(decoded);
      }
    } catch (error: unknown) {
      if (error instanceof Error && error.message === 'decode-bomb') {
        throw error;
      }
      const code =
        error !== null && typeof error === 'object' && 'code' in error ? String(error.code) : '';
      if (code === 'ERR_BUFFER_TOO_LARGE' || code === 'ERR_OUT_OF_RANGE') {
        throw new Error('decode-bomb');
      }
    }
  };
  if (isGzip(bytes)) {
    attempt(() => gunzipSync(bytes, { maxOutputLength: MAX_WRITE_DECODED_BYTES }));
  }
  if (isZlib(bytes)) {
    attempt(() => inflateSync(bytes, { maxOutputLength: MAX_WRITE_DECODED_BYTES }));
  }
  if (bytes.length >= 2) {
    attempt(() => brotliDecompressSync(bytes, { maxOutputLength: MAX_WRITE_DECODED_BYTES }));
  }
  return out;
}

function decodeBase64(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, '');
  if (compact.length < 8 || compact.length % 4 === 1) {
    return undefined;
  }
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact)) {
    return undefined;
  }
  const normalized = compact.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  const decoded = Buffer.from(padded, 'base64');
  if (decoded.length === 0) {
    return undefined;
  }
  if (decoded.length > MAX_WRITE_DECODED_BYTES) {
    throw new Error('decode-bomb');
  }
  return decoded;
}

function decodeHex(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, '');
  if (compact.length < 8 || compact.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(compact)) {
    return undefined;
  }
  const decoded = Buffer.from(compact, 'hex');
  if (decoded.length === 0) {
    return undefined;
  }
  if (decoded.length > MAX_WRITE_DECODED_BYTES) {
    throw new Error('decode-bomb');
  }
  return decoded;
}

function decodeUri(text: string): string | undefined {
  if (!/%[0-9A-Fa-f]{2}/.test(text)) {
    return undefined;
  }
  try {
    const decoded = decodeURIComponent(text);
    if (Buffer.byteLength(decoded, 'utf8') > MAX_WRITE_DECODED_BYTES) {
      throw new Error('decode-bomb');
    }
    return decoded !== text ? decoded : undefined;
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      throw error;
    }
    return undefined;
  }
}

interface JsonWalk {
  readonly strings: string[];
  readonly incomplete: boolean;
}

function looksEncodedLeaf(value: string): boolean {
  const compact = value.replace(/\s+/g, '');
  return (
    compact.length >= 24 &&
    (/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact) ||
      /^[0-9A-Fa-f]+$/.test(compact) ||
      /(?:%[0-9A-Fa-f]{2}){8,}/.test(value))
  );
}

function subtreeHasEncodedLeaf(value: unknown): boolean {
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const current = stack.pop();
    if (typeof current === 'string') {
      if (looksEncodedLeaf(current)) {
        return true;
      }
      continue;
    }
    if (Array.isArray(current)) {
      for (const entry of current) {
        stack.push(entry);
      }
      continue;
    }
    if (current !== null && typeof current === 'object') {
      for (const entry of Object.values(current)) {
        stack.push(entry);
      }
    }
  }
  return false;
}

function collectJsonStrings(root: unknown): JsonWalk {
  const strings: string[] = [];
  const stack: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 0 }];
  let walkedBytes = 0;
  let incomplete = false;
  while (stack.length > 0) {
    const node = stack.pop();
    if (node === undefined) {
      continue;
    }
    if (node.depth > MAX_JSON_DEPTH) {
      if (subtreeHasEncodedLeaf(node.value)) {
        incomplete = true;
      }
      continue;
    }
    if (typeof node.value === 'string') {
      walkedBytes += Buffer.byteLength(node.value, 'utf8');
      if (walkedBytes > MAX_JSON_WALK_BYTES) {
        incomplete = looksEncodedLeaf(node.value) || incomplete;
        continue;
      }
      if (node.value.length > 0) {
        strings.push(node.value);
      }
      continue;
    }
    if (Array.isArray(node.value)) {
      for (const entry of node.value) {
        stack.push({ value: entry, depth: node.depth + 1 });
      }
      continue;
    }
    if (node.value !== null && typeof node.value === 'object') {
      for (const entry of Object.values(node.value)) {
        stack.push({ value: entry, depth: node.depth + 1 });
      }
    }
  }
  return { strings, incomplete };
}

function decodeJsonFields(text: string): JsonWalk {
  const trimmed = text.trim();
  if (!(trimmed.startsWith('"') || trimmed.startsWith('{') || trimmed.startsWith('['))) {
    return { strings: [], incomplete: false };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    const walked = collectJsonStrings(parsed);
    const strings = walked.strings.filter((field) => field !== text);
    if (typeof parsed !== 'string') {
      strings.push(JSON.stringify(parsed));
    }
    return { strings, incomplete: walked.incomplete };
  } catch {
    return { strings: [], incomplete: false };
  }
}

const URI_RUN = /(?:%[0-9A-Fa-f]{2}){8,}/g;

function isBase64Char(char: string): boolean {
  return /[A-Za-z0-9+/_=-]/.test(char);
}

function isHexChar(char: string): boolean {
  return /[0-9A-Fa-f]/.test(char);
}

function isJoinSeparator(content: string, index: number): number {
  const char = content[index];
  if (char === ' ' || char === '\t' || char === '\n' || char === '\r') {
    return 1;
  }
  if (char === '\\' && (content[index + 1] === '\n' || content[index + 1] === '\r')) {
    return content[index + 1] === '\r' && content[index + 2] === '\n' ? 3 : 2;
  }
  return 0;
}

function looksEncodedFragment(fragment: string): boolean {
  return (
    fragment.length >= MIN_ENCODED_RUN ||
    /[0-9+/=]/.test(fragment) ||
    (/[A-Z]/.test(fragment) && /[a-z]/.test(fragment))
  );
}

function joinAlphabetRuns(
  content: string,
  isAlphabet: (char: string) => boolean,
  minLength: number,
): string[] {
  const runs: string[] = [];
  let index = 0;
  while (index < content.length) {
    if (!isAlphabet(content[index] ?? '')) {
      index += 1;
      continue;
    }
    const fragments: string[] = [];
    while (index < content.length) {
      const start = index;
      while (index < content.length && isAlphabet(content[index] ?? '')) {
        index += 1;
      }
      fragments.push(content.slice(start, index));
      let cursor = index;
      let skipped = 0;
      while (cursor < content.length) {
        const width = isJoinSeparator(content, cursor);
        if (width === 0) {
          break;
        }
        skipped += width;
        cursor += width;
      }
      if (skipped > 0 && cursor < content.length && isAlphabet(content[cursor] ?? '')) {
        index = cursor;
        continue;
      }
      break;
    }
    for (const fragment of fragments) {
      if (fragment.length >= minLength) {
        runs.push(fragment);
      }
    }
    for (let start = 0; start < fragments.length; start++) {
      const head = fragments[start] ?? '';
      if (start > 0 && !looksEncodedFragment(head)) {
        continue;
      }
      const joined = fragments.slice(start).join('');
      if (joined.length >= minLength) {
        runs.push(joined);
      }
    }
  }
  return runs;
}

function extractCandidateRuns(content: string): { runs: string[]; incomplete: boolean } {
  const runs = new Set<string>();
  const walked = decodeJsonFields(content);
  const sources = [content, ...walked.strings];
  for (const source of sources) {
    for (const run of joinAlphabetRuns(source, isBase64Char, MIN_ENCODED_RUN)) {
      runs.add(run);
    }
    for (const run of joinAlphabetRuns(source, isHexChar, MIN_ENCODED_RUN)) {
      runs.add(run);
    }
    for (const match of source.matchAll(URI_RUN)) {
      if (match[0] !== undefined) {
        runs.add(match[0]);
      }
    }
  }
  return { runs: [...runs], incomplete: walked.incomplete };
}

function shingles(value: string): Set<string> {
  const out = new Set<string>();
  if (value.length < SHINGLE_SIZE) {
    return out;
  }
  for (let i = 0; i <= value.length - SHINGLE_SIZE; i++) {
    out.add(value.slice(i, i + SHINGLE_SIZE));
  }
  return out;
}

function formsMatchPrepared(
  candidate: string,
  quarantined: string,
  quarantinedShingles: ReadonlySet<string>,
): boolean {
  if (candidate.length === 0 || quarantined.length === 0) {
    return false;
  }
  if (candidate === quarantined) {
    return true;
  }
  if (quarantined.length < SHINGLE_SIZE) {
    return candidate.includes(quarantined);
  }
  if (candidate.includes(quarantined)) {
    return true;
  }
  if (quarantinedShingles.size === 0 || candidate.length < SHINGLE_SIZE) {
    return false;
  }
  let shared = 0;
  if (candidate.length > 64 * 1024) {
    for (const shingle of quarantinedShingles) {
      if (candidate.includes(shingle)) {
        shared += 1;
      }
    }
    if (shared / quarantinedShingles.size >= PAYLOAD_CONTAINMENT) {
      return true;
    }
    const candidateShingleCount = candidate.length - SHINGLE_SIZE + 1;
    return (
      candidate.length >= MIN_CANDIDATE_CHARS &&
      shared >= MIN_SHARED_SHINGLES &&
      shared / candidateShingleCount >= CANDIDATE_CONTAINMENT
    );
  }
  const candidateShingles = shingles(candidate);
  if (candidateShingles.size === 0) {
    return false;
  }
  for (const shingle of quarantinedShingles) {
    if (candidateShingles.has(shingle)) {
      shared += 1;
    }
  }
  if (shared / quarantinedShingles.size >= PAYLOAD_CONTAINMENT) {
    return true;
  }
  return (
    candidate.length >= MIN_CANDIDATE_CHARS &&
    shared >= MIN_SHARED_SHINGLES &&
    shared / candidateShingles.size >= CANDIDATE_CONTAINMENT
  );
}

export interface PreparedQuarantineContent {
  readonly forms: readonly string[];
  readonly shingles: readonly ReadonlySet<string>[];
  readonly bomb: boolean;
}

function plainForms(content: string): string[] {
  const forms = new Set<string>();
  const variants = [
    canonicalizeText(content),
    canonicalizeText(rot13(content)),
    canonicalizeLeet(content, 'i'),
    canonicalizeLeet(content, 'l'),
    canonicalizeLeet(rot13(content), 'i'),
    canonicalizeLeet(rot13(content), 'l'),
  ];
  for (const canonical of variants) {
    if (canonical.length > 0) {
      forms.add(canonical);
      forms.add([...canonical].reverse().join(''));
    }
  }
  return [...forms];
}

function stillDecodable(bytes: Buffer): boolean {
  if (isGzip(bytes) || isZlib(bytes)) {
    return true;
  }
  try {
    if (tryDecompress(bytes).length > 0) {
      return true;
    }
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      return true;
    }
  }
  const text = looksLikeText(bytes);
  if (text === undefined) {
    return false;
  }
  try {
    return (
      decodeJsonFields(text).strings.length > 0 ||
      decodeUri(text) !== undefined ||
      decodeHex(text) !== undefined ||
      decodeBase64(text) !== undefined
    );
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      return true;
    }
    return false;
  }
}

interface DecodeRunResult extends CanonicalForms {
  readonly texts: readonly string[];
  readonly decodedBytes: number;
}

interface WriteBudget {
  decodedBytes: number;
  readonly startedAt: number;
}

function budgetExhausted(budget: WriteBudget): boolean {
  return (
    budget.decodedBytes > MAX_WRITE_DECODED_BYTES ||
    Date.now() - budget.startedAt > MAX_WRITE_DECODE_MS
  );
}

function streamDecodeOversize(content: string, budget: WriteBudget): DecodeRunResult {
  const compact = content.replace(/\\\r?\n/g, '').replace(/\s+/g, '');
  const texts = new Set<string>();
  const forms = new Set<string>();
  let bomb = false;
  let decodedBytes = 0;

  const absorb = (decoded: Buffer): void => {
    decodedBytes += decoded.length;
    budget.decodedBytes += decoded.length;
    if (budgetExhausted(budget)) {
      bomb = true;
      return;
    }
    const text = looksLikeText(decoded);
    if (text !== undefined) {
      texts.add(text);
      for (const form of plainForms(text)) {
        forms.add(form);
      }
    }
    for (const inflated of tryDecompress(decoded)) {
      budget.decodedBytes += inflated.length;
      decodedBytes += inflated.length;
      if (budgetExhausted(budget)) {
        bomb = true;
        return;
      }
      const inflatedText = looksLikeText(inflated);
      if (inflatedText !== undefined) {
        texts.add(inflatedText);
        for (const form of plainForms(inflatedText)) {
          forms.add(form);
        }
      }
    }
  };

  const scanChunks = (encoded: string, unit: number, decode: (slice: string) => Buffer): void => {
    const overlap = Math.ceil(SHINGLE_SIZE / 3) * unit;
    const chunk = Math.ceil(DECODE_CHUNK_BYTES / 3) * unit;
    for (let offset = 0; offset < encoded.length; offset += chunk) {
      if (bomb) {
        return;
      }
      const end = Math.min(encoded.length, offset + chunk + overlap);
      const slice = encoded.slice(offset, end);
      if (slice.length < unit) {
        continue;
      }
      absorb(decode(slice));
    }
  };

  try {
    if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(compact) && compact.length >= MIN_ENCODED_RUN) {
      scanChunks(compact, 4, (slice) => {
        const normalized = slice.replace(/-/g, '+').replace(/_/g, '/');
        const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
        return Buffer.from(padded, 'base64');
      });
    } else if (/^[0-9A-Fa-f]+$/.test(compact) && compact.length >= MIN_ENCODED_RUN) {
      scanChunks(compact, 2, (slice) =>
        Buffer.from(slice.slice(0, slice.length - (slice.length % 2)), 'hex'),
      );
    }
  } catch {
    bomb = true;
  }
  return { forms: [...forms], bomb, texts: [...texts], decodedBytes };
}

function decodeRun(content: string, budget: WriteBudget): DecodeRunResult {
  const initial = Buffer.from(content, 'utf8');
  if (initial.length > MAX_DECODE_BYTES) {
    return streamDecodeOversize(content, budget);
  }
  if (initial.length <= 128 && /^[0-9a-fA-F]+$/.test(content) && content.length % 2 === 0) {
    const forms = new Set<string>([canonicalizeText(content)]);
    const texts = new Set<string>([content]);
    try {
      const hex = decodeHex(content);
      if (hex !== undefined) {
        budget.decodedBytes += hex.length;
        const text = looksLikeText(hex);
        if (text !== undefined) {
          texts.add(text);
          forms.add(canonicalizeText(text));
        }
      }
    } catch {
      return { forms: [...forms], bomb: true, texts: [...texts], decodedBytes: initial.length };
    }
    return {
      forms: [...forms].filter((form) => form.length > 0),
      bomb: budgetExhausted(budget),
      texts: [...texts],
      decodedBytes: initial.length,
    };
  }
  const texts = new Set<string>([content]);
  const queue: DecodeNode[] = [{ bytes: initial, depth: 0 }];
  const seen = new Set<string>([initial.toString('base64')]);
  let bomb = false;
  let nodes = 1;
  let totalBytes = initial.length;

  const enqueue = (bytes: Buffer, depth: number): void => {
    if (bytes.length > MAX_WRITE_DECODED_BYTES) {
      bomb = true;
      return;
    }
    budget.decodedBytes += bytes.length;
    if (budgetExhausted(budget)) {
      bomb = true;
      return;
    }
    const key = bytes.toString('base64');
    if (seen.has(key)) {
      return;
    }
    if (nodes >= MAX_DECODE_NODES || totalBytes + bytes.length > MAX_WRITE_DECODED_BYTES) {
      bomb = true;
      return;
    }
    seen.add(key);
    nodes += 1;
    totalBytes += bytes.length;
    queue.push({ bytes, depth });
    const text = looksLikeText(bytes);
    if (text !== undefined) {
      texts.add(text);
    }
  };

  try {
    while (queue.length > 0) {
      const node = queue.shift();
      if (node === undefined) {
        continue;
      }
      if (node.depth >= MAX_DECODE_LAYERS) {
        if (stillDecodable(node.bytes)) {
          bomb = true;
        }
        continue;
      }
      for (const decoded of tryDecompress(node.bytes)) {
        enqueue(decoded, node.depth + 1);
      }
      const text = looksLikeText(node.bytes);
      if (text === undefined) {
        continue;
      }
      const rotated = rot13(text);
      if (rotated !== text) {
        enqueue(Buffer.from(rotated, 'utf8'), node.depth + 1);
      }
      const uri = decodeUri(text);
      if (uri !== undefined) {
        enqueue(Buffer.from(uri, 'utf8'), node.depth + 1);
      }
      const hex = decodeHex(text);
      if (hex !== undefined) {
        enqueue(hex, node.depth + 1);
      }
      const b64 = decodeBase64(text);
      if (b64 !== undefined) {
        enqueue(b64, node.depth + 1);
      }
    }
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      bomb = true;
    } else {
      bomb = true;
    }
  }

  const forms = new Set<string>();
  for (const text of texts) {
    for (const form of plainForms(text)) {
      forms.add(form);
    }
  }
  return { forms: [...forms], bomb, texts: [...texts], decodedBytes: totalBytes };
}

/** Expand one content value into bounded decoded forms. */
export function expandContentForms(content: string): CanonicalForms {
  const oversize = Buffer.byteLength(content, 'utf8') > MAX_DECODE_BYTES;
  const bulky = content.length > 8192;
  const forms = new Set<string>(
    oversize || bulky
      ? [canonicalizeText(content), canonicalizeLeet(content, 'i'), canonicalizeLeet(content, 'l')]
      : plainForms(content),
  );
  const extracted = extractCandidateRuns(content);
  const pending = extracted.runs;
  if (!oversize) {
    pending.unshift(content);
  }
  const seen = new Set<string>();
  const budget: WriteBudget = { decodedBytes: 0, startedAt: Date.now() };
  let bomb = extracted.incomplete;
  while (pending.length > 0) {
    const run = pending.shift();
    if (run === undefined || run.length === 0 || seen.has(run)) {
      continue;
    }
    if (budgetExhausted(budget)) {
      bomb = true;
      break;
    }
    seen.add(run);
    const decoded = decodeRun(run, budget);
    budget.decodedBytes += decoded.decodedBytes > 0 ? 0 : 0;
    if (decoded.bomb || budgetExhausted(budget)) {
      bomb = true;
    }
    for (const form of decoded.forms) {
      forms.add(form);
    }
    for (const text of decoded.texts) {
      const nested = extractCandidateRuns(text);
      if (nested.incomplete) {
        bomb = true;
      }
      for (const candidate of nested.runs) {
        if (!seen.has(candidate)) {
          pending.push(candidate);
        }
      }
      if (budgetExhausted(budget)) {
        bomb = true;
        break;
      }
    }
  }
  return { forms: [...forms].filter((form) => form.length > 0), bomb };
}

/** Precompute canonical forms and shingles for one quarantined record. */
export function prepareQuarantineContent(content: string): PreparedQuarantineContent {
  const expanded = expandContentForms(content);
  return {
    forms: expanded.forms,
    shingles: expanded.forms.map((form) => shingles(form)),
    bomb: expanded.bomb,
  };
}

/** Match already expanded candidate forms against precomputed quarantined forms. */
export function expandedMatchesPrepared(
  left: CanonicalForms,
  prepared: PreparedQuarantineContent,
): boolean {
  if (left.bomb || prepared.bomb) {
    return true;
  }
  for (const form of left.forms) {
    for (let i = 0; i < prepared.forms.length; i++) {
      const target = prepared.forms[i];
      const targetShingles = prepared.shingles[i];
      if (target !== undefined && targetShingles !== undefined) {
        if (formsMatchPrepared(form, target, targetShingles)) {
          return true;
        }
      }
    }
  }
  return false;
}

/** Match a candidate against precomputed quarantined forms. */
export function candidateMatchesPrepared(
  candidate: string,
  prepared: PreparedQuarantineContent,
): boolean {
  return expandedMatchesPrepared(expandContentForms(candidate), prepared);
}

/** True when candidate carries a designated record after canonicalization. */
export function contentMatchesQuarantine(candidate: string, quarantined: string): boolean {
  return candidateMatchesPrepared(candidate, prepareQuarantineContent(quarantined));
}
