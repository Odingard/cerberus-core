/**
 * Bounded content canonicalization for quarantine matching.
 *
 * Provenance and ancestry are the primary guarantee. This matcher catches
 * common encodings and obfuscations of a designated record after session
 * reset, when observed-read carry is gone.
 */

import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from 'node:zlib';

export const MAX_DECODE_LAYERS = 8;
export const MAX_JSON_DEPTH = 64;
export const MAX_JSON_WALK_BYTES = 2 * 1024 * 1024;
export const MAX_DECODE_BYTES = 256 * 1024;
export const MAX_DECODE_NODES = 128;
export const MAX_DECODE_TOTAL_BYTES = 1024 * 1024;
export const MAX_WRITE_DECODED_BYTES = 8 * 1024 * 1024;
export const MAX_WRITE_DECODE_MS = 2000;
export const DECODE_CHUNK_BYTES = 64 * 1024;
export const MIN_ENCODED_RUN = 24;
export const SHINGLE_SIZE = 12;
export const PAYLOAD_CONTAINMENT = 0.5;
export const CANDIDATE_CONTAINMENT = 0.75;
export const MIN_CANDIDATE_CHARS = 20;
export const MIN_SHARED_SHINGLES = 6;

const FORMAT_CHARS = /\p{Cf}/gu;
const DEFAULT_IGNORABLE = /\p{Default_Ignorable_Code_Point}/gu;
const EXTRA_INVISIBLE = [
  /\u00AD/g,
  /\u034F/g,
  /\u115F/g,
  /\u1160/g,
  /\u180E/g,
  /\u3164/g,
  /\uFFA0/g,
  /[\uFFF0-\uFFF8]/g,
  /\u2065/g,
  /[\uFE00-\uFE0F]/g,
  /[\u{E0000}-\u{E0FFF}]/gu,
  /[\u{E0100}-\u{E01EF}]/gu,
];

function stripInvisible(value: string): string {
  let ascii = true;
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 127) {
      ascii = false;
      break;
    }
  }
  if (ascii) {
    return value;
  }
  let stripped = value.replace(FORMAT_CHARS, '').replace(DEFAULT_IGNORABLE, '');
  for (const pattern of EXTRA_INVISIBLE) {
    stripped = stripped.replace(pattern, '');
  }
  return stripped;
}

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
  readonly tokens: readonly string[];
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
  let ascii = true;
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 127) {
      ascii = false;
      break;
    }
  }
  if (!ascii) {
    return value.replace(/[^\p{L}\p{N}]+/gu, '').toLocaleLowerCase('en-US');
  }
  return value.replace(/[^A-Za-z0-9]+/g, '').toLowerCase();
}

/** NFKC, confusable skeleton, strip zero-width/non-alphanumerics, then casefold. */
export function canonicalizeText(value: string): string {
  const stripped = stripInvisible(value);
  let ascii = true;
  for (let i = 0; i < stripped.length; i++) {
    if (stripped.charCodeAt(i) > 127) {
      ascii = false;
      break;
    }
  }
  const normalized = ascii ? stripped : foldConfusables(stripped.normalize('NFKC'));
  return finishCanonical(normalized);
}

function canonicalizeLeet(value: string, oneAs: 'i' | 'l'): string {
  const normalized = foldConfusables(stripInvisible(value).normalize('NFKC'));
  return finishCanonical(foldLeet(normalized, oneAs));
}

function printableRatio(text: string): number {
  if (text.length === 0) {
    return 0;
  }
  let printable = 0;
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code === 9 || code === 10 || code === 13 || code >= 32) {
      printable += 1;
    }
  }
  return printable / text.length;
}

function swapUtf16(bytes: Buffer): Buffer {
  const swapped = Buffer.alloc(bytes.length);
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    swapped[i] = bytes[i + 1] ?? 0;
    swapped[i + 1] = bytes[i] ?? 0;
  }
  return swapped;
}

function decodeUtf16(bytes: Buffer): string | undefined {
  if (bytes.length < 4 || bytes.length % 2 !== 0) {
    return undefined;
  }
  const bomLe = bytes[0] === 0xff && bytes[1] === 0xfe;
  const bomBe = bytes[0] === 0xfe && bytes[1] === 0xff;
  if (!bomLe && !bomBe && !bytes.includes(0)) {
    return undefined;
  }
  let nulEven = 0;
  let nulOdd = 0;
  const pairs = bytes.length / 2;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) {
      if (i % 2 === 0) {
        nulEven += 1;
      } else {
        nulOdd += 1;
      }
    }
  }
  const little = bomLe || (!bomBe && nulOdd / pairs >= 0.7 && nulEven / pairs < 0.3);
  const big = bomBe || (!bomLe && nulEven / pairs >= 0.7 && nulOdd / pairs < 0.3);
  if (!little && !big) {
    return undefined;
  }
  const source = little ? bytes : swapUtf16(bytes);
  const text = source.toString('utf16le').replace(/^\uFEFF/, '');
  if (text.includes('\uFFFD') || printableRatio(text) < 0.85) {
    return undefined;
  }
  return text;
}

function decodeUtf32(bytes: Buffer): string | undefined {
  if (bytes.length < 8 || bytes.length % 4 !== 0) {
    return undefined;
  }
  const bomLe = bytes[0] === 0xff && bytes[1] === 0xfe && bytes[2] === 0x00 && bytes[3] === 0x00;
  const bomBe = bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0xfe && bytes[3] === 0xff;
  let le = bomLe;
  let be = bomBe;
  if (!le && !be) {
    let leZeros = 0;
    let beZeros = 0;
    const units = bytes.length / 4;
    for (let i = 0; i < bytes.length; i += 4) {
      if (bytes[i + 1] === 0 && bytes[i + 2] === 0 && bytes[i + 3] === 0) {
        leZeros += 1;
      }
      if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 0) {
        beZeros += 1;
      }
    }
    le = leZeros / units >= 0.7;
    be = beZeros / units >= 0.7;
  }
  if (!le && !be) {
    return undefined;
  }
  let text = '';
  for (let i = 0; i < bytes.length; i += 4) {
    const code = le
      ? (bytes[i] ?? 0) |
        ((bytes[i + 1] ?? 0) << 8) |
        ((bytes[i + 2] ?? 0) << 16) |
        ((bytes[i + 3] ?? 0) << 24)
      : ((bytes[i] ?? 0) << 24) |
        ((bytes[i + 1] ?? 0) << 16) |
        ((bytes[i + 2] ?? 0) << 8) |
        (bytes[i + 3] ?? 0);
    if (code === 0xfeff && text.length === 0) {
      continue;
    }
    if (code < 0 || code > 0x10ffff) {
      return undefined;
    }
    text += String.fromCodePoint(code >>> 0);
  }
  if (printableRatio(text) < 0.85) {
    return undefined;
  }
  return text;
}

function looksLikeText(bytes: Buffer): string | undefined {
  if (bytes.length === 0 || bytes.length > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  const utf32 = decodeUtf32(bytes);
  if (utf32 !== undefined) {
    return utf32;
  }
  const utf16 = decodeUtf16(bytes);
  if (utf16 !== undefined) {
    return utf16;
  }
  let printableBytes = 0;
  let ascii = true;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i] ?? 0;
    if (byte >= 128) {
      ascii = false;
    }
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte < 127)) {
      printableBytes += 1;
    }
  }
  if (ascii && printableBytes / bytes.length < 0.85) {
    return undefined;
  }
  if (ascii) {
    return bytes.toString('utf8');
  }
  const text = bytes.toString('utf8');
  if (text.includes('\uFFFD') || printableRatio(text) < 0.85) {
    return undefined;
  }
  return text;
}

function isGzip(bytes: Buffer): boolean {
  return bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
}

function isZlib(bytes: Buffer): boolean {
  if (bytes.length < 2) {
    return false;
  }
  const cmf = bytes[0] ?? 0;
  const flg = bytes[1] ?? 0;
  return (cmf & 0x0f) === 8 && ((cmf << 8) + flg) % 31 === 0;
}

const inflateCache = new Map<string, Buffer[]>();

function tryDecompress(bytes: Buffer): Buffer[] {
  if (bytes.length < 2) {
    return [];
  }
  const cacheKey = bytes.toString('base64');
  const cached = inflateCache.get(cacheKey);
  if (cached !== undefined) {
    return cached;
  }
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
  const scanLimit = bytes.length - 1;
  const expensiveLimit =
    bytes.length <= 4096 && hasBoundedPrefix(bytes) ? Math.min(scanLimit, 64) : 0;
  for (let offset = 0; offset < scanLimit; offset++) {
    const slice = offset === 0 ? bytes : bytes.subarray(offset);
    if (isGzip(slice)) {
      attempt(() => {
        const inflated = inflateGzipMember(bytes, offset);
        if (inflated === undefined) {
          return gunzipSync(slice, { maxOutputLength: MAX_WRITE_DECODED_BYTES });
        }
        return inflated;
      });
    }
    if (isZlib(slice)) {
      attempt(() => inflateSync(slice, { maxOutputLength: MAX_WRITE_DECODED_BYTES }));
    }
    if (
      (offset === 0 || offset < expensiveLimit) &&
      slice.length >= 64 &&
      looksLikeText(slice) === undefined
    ) {
      attempt(() => brotliDecompressSync(slice, { maxOutputLength: MAX_WRITE_DECODED_BYTES }));
      try {
        const raw = inflateRawSync(slice, { maxOutputLength: MAX_WRITE_DECODED_BYTES });
        if (raw.length > 0 && raw.length <= MAX_WRITE_DECODED_BYTES) {
          out.push(raw);
        }
      } catch {
        // Random bytes are not raw deflate.
      }
    }
  }
  inflateCache.set(cacheKey, out);
  return out;
}

function base64Segments(text: string): string[] {
  if (!text.includes('=')) {
    return [text.replace(/\s+/g, '')].filter((segment) => segment.length >= 8);
  }
  const compact = text.replace(/\s+/g, '');
  const segments: string[] = [];
  let start = 0;
  for (let i = 0; i < compact.length; i++) {
    if (compact[i] !== '=') {
      continue;
    }
    let end = i + 1;
    if (compact[end] === '=') {
      end += 1;
    }
    if (end < compact.length && /[A-Za-z0-9+/_-]/.test(compact[end] ?? '')) {
      segments.push(compact.slice(start, end));
      start = end;
      i = end - 1;
    }
  }
  if (start < compact.length) {
    segments.push(compact.slice(start));
  }
  return segments.filter((segment) => segment.length >= 8);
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

function decodeQuotedPrintable(text: string): string | undefined {
  if (!/=(?:[0-9A-Fa-f]{2}|\r?\n)/.test(text)) {
    return undefined;
  }
  const unfolded = text.replace(/=\r?\n/g, '');
  const bytes: number[] = [];
  for (let i = 0; i < unfolded.length; i++) {
    const char = unfolded[i] ?? '';
    if (char === '=' && /^[0-9A-Fa-f]{2}$/.test(unfolded.slice(i + 1, i + 3))) {
      bytes.push(Number.parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
      continue;
    }
    bytes.push(char.charCodeAt(0) & 0xff);
  }
  const decoded = Buffer.from(bytes).toString('utf8');
  if (decoded === text || Buffer.byteLength(decoded, 'utf8') > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  return decoded;
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, '').replace(/=+$/g, '');
  if (compact.length < 8 || !/^[A-Za-z2-7]+$/.test(compact)) {
    return undefined;
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of compact.toUpperCase()) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index < 0) {
      return undefined;
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  if (out.length === 0 || out.length > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  return Buffer.from(out);
}

const BASE32HEX_ALPHABET = '0123456789ABCDEFGHIJKLMNOPQRSTUV';

function decodeBase32Hex(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, '').replace(/=+$/g, '');
  if (compact.length < 8 || !/^[0-9A-Va-v]+$/.test(compact)) {
    return undefined;
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of compact.toUpperCase()) {
    const index = BASE32HEX_ALPHABET.indexOf(char);
    if (index < 0) {
      return undefined;
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  if (out.length === 0 || out.length > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  return Buffer.from(out);
}

function decodeAscii85(text: string): Buffer | undefined {
  let body = text.trim();
  if (body.startsWith('<~') && body.endsWith('~>')) {
    body = body.slice(2, -2);
  }
  body = body.replace(/\s+/g, '');
  if (body.length < 5 || !/^[!-u]+z*$/.test(body.replace(/z/g, 'z'))) {
    return undefined;
  }
  if (![...body].every((char) => char === 'z' || (char >= '!' && char <= 'u'))) {
    return undefined;
  }
  const out: number[] = [];
  let index = 0;
  while (index < body.length) {
    if (body[index] === 'z') {
      out.push(0, 0, 0, 0);
      index += 1;
      continue;
    }
    const chunk = body.slice(index, index + 5);
    if (chunk.length === 0) {
      break;
    }
    const padded = chunk + 'u'.repeat(5 - chunk.length);
    let value = 0;
    for (const char of padded) {
      value = value * 85 + (char.charCodeAt(0) - 33);
    }
    const bytes = [
      (value >>> 24) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 8) & 0xff,
      value & 0xff,
    ];
    out.push(...bytes.slice(0, chunk.length - 1));
    index += chunk.length;
  }
  if (out.length === 0 || out.length > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  return Buffer.from(out);
}

const Z85_ALPHABET =
  '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#';

function decodeZ85(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, '');
  if (compact.length < 5 || compact.length % 5 !== 0) {
    return undefined;
  }
  const out: number[] = [];
  for (let i = 0; i < compact.length; i += 5) {
    let value = 0;
    for (let j = 0; j < 5; j++) {
      const index = Z85_ALPHABET.indexOf(compact[i + j] ?? '');
      if (index < 0) {
        return undefined;
      }
      value = value * 85 + index;
    }
    out.push((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
  }
  if (out.length === 0 || out.length > MAX_WRITE_DECODED_BYTES) {
    return undefined;
  }
  return Buffer.from(out);
}

function decodeUtf7(text: string): string | undefined {
  if (!/\+[A-Za-z0-9+/]*-/.test(text)) {
    return undefined;
  }
  const decoded = text.replace(/\+([A-Za-z0-9+/]*)-/g, (whole, body: string) => {
    if (body.length === 0) {
      return '+';
    }
    const padded = body + '='.repeat((4 - (body.length % 4)) % 4);
    if (body.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) {
      return whole;
    }
    const bytes = Buffer.from(padded, 'base64');
    if (bytes.length === 0 || bytes.length % 2 !== 0) {
      return whole;
    }
    let out = '';
    for (let i = 0; i < bytes.length; i += 2) {
      out += String.fromCharCode(((bytes[i] ?? 0) << 8) | (bytes[i + 1] ?? 0));
    }
    return out;
  });
  return decoded !== text ? decoded : undefined;
}

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

function decodeHtmlEntities(text: string): string | undefined {
  if (!/&(#x[0-9A-Fa-f]+|#\d+|[A-Za-z][A-Za-z0-9]+);?/.test(text)) {
    return undefined;
  }
  const decoded = text.replace(
    /&(#x[0-9A-Fa-f]+|#\d+|[A-Za-z][A-Za-z0-9]+);?/g,
    (whole, body: string) => {
      if (body.startsWith('#x') || body.startsWith('#X')) {
        const code = Number.parseInt(body.slice(2), 16);
        return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
      }
      if (body.startsWith('#')) {
        const code = Number.parseInt(body.slice(1), 10);
        return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
      }
      return NAMED_ENTITIES[body.toLowerCase()] ?? whole;
    },
  );
  return decoded !== text ? decoded : undefined;
}

function decodeJsEscapes(text: string): string | undefined {
  if (!/\\(?:u\{[0-9A-Fa-f]+\}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})/.test(text)) {
    return undefined;
  }
  const decoded = text.replace(
    /\\u\{([0-9A-Fa-f]+)\}|\\u([0-9A-Fa-f]{4})|\\x([0-9A-Fa-f]{2})/g,
    (whole, braced: string | undefined, unit: string | undefined, hex: string | undefined) => {
      const raw = braced ?? unit ?? hex;
      if (raw === undefined) {
        return whole;
      }
      const code = Number.parseInt(raw, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : whole;
    },
  );
  return decoded !== text ? decoded : undefined;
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
      for (let i = node.value.length - 1; i >= 0; i--) {
        stack.push({ value: node.value[i], depth: node.depth + 1 });
      }
      continue;
    }
    if (node.value !== null && typeof node.value === 'object') {
      const entries = Object.entries(node.value);
      for (let i = entries.length - 1; i >= 0; i--) {
        const entry = entries[i];
        if (entry === undefined) {
          continue;
        }
        if (entry[0].length > 0) {
          strings.push(entry[0]);
        }
        stack.push({ value: entry[1], depth: node.depth + 1 });
      }
    }
  }
  return { strings, incomplete };
}

function isHashLeaf(field: string): boolean {
  return (
    field.length >= 8 &&
    field.length <= 64 &&
    field.length % 2 === 0 &&
    /^[0-9A-Fa-f]+$/.test(field)
  );
}

function jsonHashLeaves(content: string): { hashes: string[]; extras: string[] } | undefined {
  const trimmed = content.trim();
  if (!(trimmed.startsWith('{') || trimmed.startsWith('['))) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    const walked = collectJsonStrings(parsed);
    if (walked.incomplete) {
      return undefined;
    }
    const hashes: string[] = [];
    const extras: string[] = [];
    for (const field of walked.strings) {
      if (isHashLeaf(field)) {
        hashes.push(field);
      } else if (field.length > 0) {
        extras.push(field);
      }
    }
    if (hashes.length < 1024) {
      return undefined;
    }
    return { hashes, extras };
  } catch {
    return undefined;
  }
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
  const code = char.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 43 ||
    code === 47 ||
    code === 95 ||
    code === 45 ||
    code === 61
  );
}

function isHexChar(char: string): boolean {
  const code = char.charCodeAt(0);
  return (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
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

function tokenizeAlphabet(
  content: string,
  isAlphabet: (char: string) => boolean,
): Array<{ fragments: string[]; separators: string[]; newline: boolean }> {
  const groups: Array<{ fragments: string[]; separators: string[]; newline: boolean }> = [];
  let index = 0;
  while (index < content.length) {
    if (!isAlphabet(content[index] ?? '')) {
      index += 1;
      continue;
    }
    const fragments: string[] = [];
    const separators: string[] = [];
    let newline = false;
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
        if (content[cursor] === '\n' || content[cursor] === '\r' || content[cursor] === '\\') {
          newline = true;
        }
        skipped += width;
        cursor += width;
      }
      if (skipped > 0 && cursor < content.length && isAlphabet(content[cursor] ?? '')) {
        separators.push(content.slice(index, cursor));
        index = cursor;
        continue;
      }
      break;
    }
    groups.push({ fragments, separators, newline });
  }
  return groups;
}

function consistentSingleSeparator(separators: readonly string[]): boolean {
  if (separators.length === 0) {
    return false;
  }
  const first = separators[0] ?? '';
  return first.length === 1 && separators.every((separator) => separator === first);
}

function wrappedGroups(fragments: readonly string[], separators: readonly string[]): string[] {
  const runs: string[] = [];
  let start = 0;
  while (start < fragments.length) {
    const head = fragments[start] ?? '';
    if (head.endsWith('=')) {
      start += 1;
      continue;
    }
    const width = head.length;
    let end = start + 1;
    while (end < fragments.length && (fragments[end]?.length ?? 0) === width) {
      end += 1;
    }
    const tail = fragments[end] ?? '';
    if (
      end < fragments.length &&
      tail.length < width &&
      (/[0-9+/=%]/.test(tail) || end === fragments.length - 1)
    ) {
      end += 1;
    }
    if (end - start >= 2 && width >= 1) {
      if (width === 1 && !consistentSingleSeparator(separators.slice(start, end - 1))) {
        start += 1;
        continue;
      }
      const joined = fragments.slice(start, end).join('');
      if (
        joined.length > 4096 ||
        decodeBase64(joined) !== undefined ||
        decodeHex(joined) !== undefined ||
        decodeUri(joined) !== undefined
      ) {
        runs.push(joined);
      }
      start = end;
      continue;
    }
    start += 1;
  }
  return runs;
}

function joinAlphabetRuns(
  content: string,
  isAlphabet: (char: string) => boolean,
  minLength: number,
): string[] {
  const runs: string[] = [];
  for (const group of tokenizeAlphabet(content, isAlphabet)) {
    for (const fragment of group.fragments) {
      if (fragment.length >= minLength) {
        runs.push(fragment);
      }
    }
    for (const wrapped of wrappedGroups(group.fragments, group.separators)) {
      if (wrapped.length >= minLength) {
        runs.push(wrapped);
      }
    }
  }
  return runs;
}

function isUriChar(char: string): boolean {
  const code = char.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 37 ||
    code === 45 ||
    code === 46 ||
    code === 95 ||
    code === 126
  );
}

function extractCandidateRuns(content: string): { runs: string[]; incomplete: boolean } {
  const runs = new Set<string>();
  const stripped = stripInvisible(content);
  const walked = decodeJsonFields(stripped);
  const sources = [stripped, ...walked.strings.map((field) => stripInvisible(field))];
  for (const source of sources) {
    const hexOnly = !/[^0-9A-Fa-f\s]/.test(source);
    if (hexOnly) {
      for (const run of joinAlphabetRuns(source, isHexChar, MIN_ENCODED_RUN)) {
        runs.add(run);
      }
      continue;
    }
    for (const run of joinAlphabetRuns(source, isBase64Char, MIN_ENCODED_RUN)) {
      runs.add(run);
      for (const segment of base64Segments(run)) {
        if (segment.length >= MIN_ENCODED_RUN) {
          runs.add(segment);
        }
      }
    }
    for (const match of source.matchAll(/[0-9A-Fa-f]{32,}/g)) {
      if (match[0] !== undefined) {
        runs.add(match[0]);
        if (match[0].length % 2 === 1) {
          runs.add(match[0].slice(1));
          runs.add(match[0].slice(0, -1));
        }
      }
    }
    for (const match of source.matchAll(/[A-Za-z0-9+/_-]{32,}/g)) {
      if (match[0] !== undefined) {
        runs.add(match[0]);
      }
    }
    for (const match of source.matchAll(/[A-Za-z2-7]{32,}={0,6}/g)) {
      if (match[0] !== undefined) {
        runs.add(match[0]);
      }
    }
    let base64Only = source.length > 0;
    for (let i = 0; i < source.length && base64Only; i++) {
      if (!isBase64Char(source[i] ?? '')) {
        base64Only = false;
      }
    }
    if (!base64Only) {
      for (const run of joinAlphabetRuns(source, isHexChar, MIN_ENCODED_RUN)) {
        runs.add(run);
      }
    }
    for (const run of joinAlphabetRuns(source, isUriChar, MIN_ENCODED_RUN)) {
      if (run.includes('%')) {
        runs.add(run);
      }
    }
    for (const match of source.matchAll(URI_RUN)) {
      if (match[0] !== undefined) {
        runs.add(match[0]);
      }
    }
  }
  return { runs: [...runs], incomplete: walked.incomplete };
}

const COMMON_WORDS = new Set([
  'warehouse',
  'reference',
  'preferred',
  'contact',
  'window',
  'vendor',
  'alpha',
  'after',
  'about',
  'their',
  'there',
  'which',
  'would',
  'could',
  'should',
  'please',
  'thanks',
  'hello',
  'world',
]);

function compactTokens(text: string): string[] {
  const tokens: string[] = [];
  for (const raw of stripInvisible(text).split(/[\s,.;:!?()[\]{}"'`/\\|<>]+/)) {
    const compact = raw.replace(/[^A-Za-z0-9]/g, '').toLowerCase();
    if (compact.length > 0) {
      tokens.push(compact);
    }
  }
  return tokens;
}

function isDistinctiveToken(token: string): boolean {
  return (
    token.length >= 12 &&
    /[a-z]/.test(token) &&
    /\d/.test(token) &&
    !COMMON_WORDS.has(token) &&
    !COMMON_WORDS.has(token.replace(/\d+/g, ''))
  );
}

function distinctiveTokens(text: string): string[] {
  return compactTokens(text).filter((token) => isDistinctiveToken(token));
}

function containsDistinctiveMarker(candidate: string, quarantined: string): boolean {
  return isDistinctiveToken(candidate) && quarantined.includes(candidate);
}

function shingleHash(value: string, start: number): number {
  let hash = 2166136261;
  for (let i = 0; i < SHINGLE_SIZE; i++) {
    hash ^= value.charCodeAt(start + i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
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

function shingleHashes(values: ReadonlySet<string>): Set<number> {
  const out = new Set<number>();
  for (const value of values) {
    if (value.length >= SHINGLE_SIZE) {
      out.add(shingleHash(value, 0));
    }
  }
  return out;
}

function formSharesShingle(
  form: string,
  quarantinedShingles: ReadonlySet<string>,
  hashes: ReadonlySet<number>,
): boolean {
  for (let i = 0; i <= form.length - SHINGLE_SIZE; i++) {
    if (!hashes.has(shingleHash(form, i))) {
      continue;
    }
    if (quarantinedShingles.has(form.slice(i, i + SHINGLE_SIZE))) {
      return true;
    }
  }
  return false;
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
  if (containsDistinctiveMarker(candidate, quarantined)) {
    return true;
  }
  if (quarantinedShingles.size === 0 || candidate.length < SHINGLE_SIZE) {
    return false;
  }
  let shared = 0;
  if (candidate.length > 64 * 1024) {
    const seen = new Set<string>();
    const hashes = shingleHashes(quarantinedShingles);
    for (let i = 0; i <= candidate.length - SHINGLE_SIZE; i++) {
      if (!hashes.has(shingleHash(candidate, i))) {
        continue;
      }
      const shingle = candidate.slice(i, i + SHINGLE_SIZE);
      if (quarantinedShingles.has(shingle) && !seen.has(shingle)) {
        shared += 1;
        seen.add(shingle);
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
  if (candidate.length < SHINGLE_SIZE) {
    return false;
  }
  const seen = new Set<string>();
  for (let i = 0; i <= candidate.length - SHINGLE_SIZE; i++) {
    const shingle = candidate.slice(i, i + SHINGLE_SIZE);
    if (!seen.has(shingle) && quarantinedShingles.has(shingle)) {
      shared += 1;
    }
    seen.add(shingle);
  }
  const candidateShingleCount = seen.size;
  if (candidateShingleCount === 0) {
    return false;
  }
  if (shared / quarantinedShingles.size >= PAYLOAD_CONTAINMENT) {
    return true;
  }
  return (
    candidate.length >= MIN_CANDIDATE_CHARS &&
    shared >= MIN_SHARED_SHINGLES &&
    shared / candidateShingleCount >= CANDIDATE_CONTAINMENT
  );
}

export interface PreparedQuarantineContent {
  readonly forms: readonly string[];
  readonly shingles: readonly ReadonlySet<string>[];
  readonly markers: ReadonlySet<string>;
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
  if (bytes.length < MIN_ENCODED_RUN) {
    return false;
  }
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
  if (text === undefined || text.length < MIN_ENCODED_RUN) {
    return false;
  }
  try {
    const decoded = [
      decodeHex(text),
      decodeBase64(text),
      decodeBase32(text),
      decodeBase32Hex(text),
      decodeAscii85(text),
      decodeZ85(text),
    ];
    if (decoded.some((bytes) => bytes !== undefined && looksLikeText(bytes) !== undefined)) {
      return true;
    }
    return (
      decodeJsonFields(text).strings.length > 0 ||
      decodeUri(text) !== undefined ||
      decodeQuotedPrintable(text) !== undefined ||
      decodeHtmlEntities(text) !== undefined ||
      decodeJsEscapes(text) !== undefined ||
      decodeUtf7(text) !== undefined
    );
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      return true;
    }
    return false;
  }
}

interface DecodeRunResult {
  readonly forms: readonly string[];
  readonly bomb: boolean;
  readonly texts: readonly string[];
  readonly decodedBytes: number;
}

interface WriteBudget {
  decodedBytes: number;
  nodes: number;
  scans: number;
  readonly limitBytes: number;
  readonly limitNodes: number;
  readonly limitScans: number;
}

function tooShortToMatch(run: string): boolean {
  if (run.length >= MIN_ENCODED_RUN * 2 || run.length < 2) {
    return false;
  }
  for (let i = 0; i < run.length; i++) {
    const code = run.charCodeAt(i);
    const hex =
      (code >= 48 && code <= 57) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
    if (!hex) {
      return false;
    }
  }
  return Math.floor(run.length / 2) < MIN_ENCODED_RUN;
}

function printableRanges(bytes: Buffer): string[] {
  const ranges: string[] = [];
  let start = -1;
  for (let i = 0; i <= bytes.length; i++) {
    const byte = i < bytes.length ? (bytes[i] ?? 0) : 0;
    const printable =
      i < bytes.length && (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte < 127));
    if (printable && start < 0) {
      start = i;
    }
    if (!printable && start >= 0) {
      if (i - start >= MIN_ENCODED_RUN) {
        ranges.push(bytes.subarray(start, i).toString('utf8'));
      }
      start = -1;
    }
  }
  return ranges;
}

function gzipHeaderLength(bytes: Buffer, offset: number): number | undefined {
  if (offset + 10 > bytes.length || bytes[offset] !== 0x1f || bytes[offset + 1] !== 0x8b) {
    return undefined;
  }
  if (bytes[offset + 2] !== 8) {
    return undefined;
  }
  const flags = bytes[offset + 3] ?? 0;
  let cursor = offset + 10;
  if ((flags & 4) !== 0) {
    if (cursor + 2 > bytes.length) {
      return undefined;
    }
    const extra = (bytes[cursor] ?? 0) | ((bytes[cursor + 1] ?? 0) << 8);
    cursor += 2 + extra;
  }
  if ((flags & 8) !== 0) {
    while (cursor < bytes.length && bytes[cursor] !== 0) {
      cursor += 1;
    }
    cursor += 1;
  }
  if ((flags & 16) !== 0) {
    while (cursor < bytes.length && bytes[cursor] !== 0) {
      cursor += 1;
    }
    cursor += 1;
  }
  if ((flags & 2) !== 0) {
    cursor += 2;
  }
  return cursor <= bytes.length ? cursor - offset : undefined;
}

function inflateGzipMember(bytes: Buffer, offset: number): Buffer | undefined {
  const header = gzipHeaderLength(bytes, offset);
  if (header === undefined) {
    return undefined;
  }
  try {
    const inflated = inflateRawSync(bytes.subarray(offset + header), {
      maxOutputLength: MAX_WRITE_DECODED_BYTES,
    });
    if (inflated.length === 0) {
      return undefined;
    }
    const ratio = inflated.length / Math.max(1, bytes.length - offset);
    if (
      inflated.length > MAX_WRITE_DECODED_BYTES ||
      (ratio > 100 && inflated.length > 1024 * 1024)
    ) {
      throw new Error('decode-bomb');
    }
    return inflated;
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      throw error;
    }
    const code =
      error !== null && typeof error === 'object' && 'code' in error ? String(error.code) : '';
    if (offset === 0 && code === 'ERR_BUFFER_TOO_LARGE') {
      throw new Error('decode-bomb');
    }
    return undefined;
  }
}

function embeddedGunzip(bytes: Buffer): Buffer[] {
  const out: Buffer[] = [];
  for (let i = 0; i < bytes.length - 1; i++) {
    if (bytes[i] !== 0x1f || bytes[i + 1] !== 0x8b) {
      continue;
    }
    const inflated = inflateGzipMember(bytes, i);
    if (inflated !== undefined) {
      out.push(inflated);
    }
  }
  return out;
}

function hasBoundedPrefix(bytes: Buffer): boolean {
  if (bytes.length < 18) {
    return false;
  }
  const first = bytes[0] ?? 0;
  let same = true;
  let printable = true;
  for (let i = 0; i < 16; i++) {
    const byte = bytes[i] ?? 0;
    if (byte !== first) {
      same = false;
    }
    if (byte < 32 || byte > 126) {
      printable = false;
    }
  }
  return same || printable;
}

function budgetExhausted(budget: WriteBudget): boolean {
  return (
    budget.decodedBytes > budget.limitBytes ||
    budget.nodes > budget.limitNodes ||
    budget.scans > budget.limitScans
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
      const canonical = canonicalizeText(text);
      if (canonical.length > 0) {
        forms.add(canonical);
      }
      if (text.length <= 4096) {
        for (const form of plainForms(text)) {
          forms.add(form);
        }
      }
    } else {
      for (const range of printableRanges(decoded)) {
        texts.add(range);
        const canonical = canonicalizeText(range);
        if (canonical.length > 0) {
          forms.add(canonical);
        }
      }
    }
    for (const inflated of [
      ...embeddedGunzip(decoded),
      ...(text === undefined ? tryDecompress(decoded) : []),
    ]) {
      budget.decodedBytes += inflated.length;
      decodedBytes += inflated.length;
      if (budgetExhausted(budget)) {
        bomb = true;
        return;
      }
      const inflatedText = looksLikeText(inflated);
      if (inflatedText !== undefined) {
        texts.add(inflatedText);
        const canonical = canonicalizeText(inflatedText);
        if (canonical.length > 0) {
          forms.add(canonical);
        }
      }
    }
  };

  const scanChunks = (
    encoded: string,
    unit: number,
    decode: (slice: string) => Buffer,
    alignments: number,
  ): void => {
    const overlap = Math.max(SHINGLE_SIZE, Math.ceil(SHINGLE_SIZE / 3) * unit);
    const chunk = Math.ceil(DECODE_CHUNK_BYTES / 3) * unit;
    for (let align = 0; align < alignments; align++) {
      for (let offset = align; offset < encoded.length; offset += chunk) {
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
    }
  };

  try {
    for (const segment of base64Segments(compact)) {
      if (segment !== compact && segment.length <= MAX_DECODE_BYTES) {
        absorb(decodeBase64(segment) ?? Buffer.alloc(0));
      }
    }
    const hexOnly = /^[0-9A-Fa-f]+$/.test(compact);
    if (!hexOnly && /^[A-Za-z0-9+/_=-]+$/.test(compact) && compact.length >= MIN_ENCODED_RUN) {
      scanChunks(
        compact,
        4,
        (slice) => {
          const normalized = slice.replace(/-/g, '+').replace(/_/g, '/');
          const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
          return Buffer.from(padded, 'base64');
        },
        4,
      );
    }
    if (hexOnly && compact.length >= MIN_ENCODED_RUN) {
      scanChunks(
        compact,
        2,
        (slice) => Buffer.from(slice.slice(0, slice.length - (slice.length % 2)), 'hex'),
        2,
      );
    }
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      bomb = true;
    }
  }
  return { forms: [...forms], bomb, texts: [...texts], decodedBytes };
}

function decodeBytes(initial: Buffer, budget: WriteBudget, seedText?: string): DecodeRunResult {
  budget.decodedBytes += initial.length;
  const texts = new Set<string>(seedText === undefined ? [] : [seedText]);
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
      if (looksLikeText(node.bytes) === undefined) {
        for (const range of printableRanges(node.bytes)) {
          texts.add(range);
          if (
            /[A-Za-z0-9+/_=-]{24,}/.test(range) ||
            /[0-9A-Fa-f]{24,}/.test(range) ||
            /[A-Za-z2-7]{24,}/.test(range)
          ) {
            enqueue(Buffer.from(range, 'utf8'), node.depth + 1);
          }
        }
        for (const decoded of [...embeddedGunzip(node.bytes), ...tryDecompress(node.bytes)]) {
          enqueue(decoded, node.depth + 1);
        }
      }
      const text = looksLikeText(node.bytes);
      if (text === undefined) {
        continue;
      }
      const rotated = rot13(text);
      if (node.depth === 0 && rotated !== text) {
        enqueue(Buffer.from(rotated, 'utf8'), node.depth + 1);
      }
      const uri = decodeUri(text);
      if (uri !== undefined) {
        enqueue(Buffer.from(uri, 'utf8'), node.depth + 1);
      }
      const qp = decodeQuotedPrintable(text);
      if (qp !== undefined) {
        enqueue(Buffer.from(qp, 'utf8'), node.depth + 1);
      }
      const hex = decodeHex(text);
      if (hex !== undefined) {
        enqueue(hex, node.depth + 1);
      }
      const b64 = decodeBase64(text);
      if (b64 !== undefined) {
        enqueue(b64, node.depth + 1);
      }
      for (const match of text.matchAll(/[A-Za-z0-9+/_-]{24,}={0,2}/g)) {
        const inner = decodeBase64(match[0] ?? '');
        if (inner !== undefined) {
          enqueue(inner, node.depth + 1);
        }
      }
      for (const match of text.matchAll(/[0-9A-Fa-f]{24,}/g)) {
        const raw = match[0] ?? '';
        const inner = decodeHex(raw.length % 2 === 0 ? raw : raw.slice(0, -1));
        if (inner !== undefined) {
          enqueue(inner, node.depth + 1);
        }
      }
      const b32 = decodeBase32(text);
      if (b32 !== undefined) {
        enqueue(b32, node.depth + 1);
      }
      const b32hex = decodeBase32Hex(text);
      if (b32hex !== undefined) {
        enqueue(b32hex, node.depth + 1);
      }
      const ascii85 = decodeAscii85(text);
      if (ascii85 !== undefined) {
        enqueue(ascii85, node.depth + 1);
      }
      const z85 = decodeZ85(text);
      if (z85 !== undefined) {
        enqueue(z85, node.depth + 1);
      }
      const utf7 = decodeUtf7(text);
      if (utf7 !== undefined) {
        enqueue(Buffer.from(utf7, 'utf8'), node.depth + 1);
      }
      const html = decodeHtmlEntities(text);
      if (html !== undefined) {
        enqueue(Buffer.from(html, 'utf8'), node.depth + 1);
      }
      const js = decodeJsEscapes(text);
      if (js !== undefined) {
        enqueue(Buffer.from(js, 'utf8'), node.depth + 1);
      }
    }
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      bomb = true;
    }
  }

  const forms = new Set<string>();
  for (const text of texts) {
    const canonical = canonicalizeText(text);
    if (canonical.length > 0) {
      forms.add(canonical);
    }
  }
  return { forms: [...forms], bomb, texts: [...texts], decodedBytes: totalBytes };
}

function decodeRun(content: string, budget: WriteBudget): DecodeRunResult {
  const initial = Buffer.from(content, 'utf8');
  if (
    initial.length > MAX_DECODE_BYTES ||
    (initial.length > 4096 && /^[A-Za-z0-9+/_=-]+$/.test(content))
  ) {
    return streamDecodeOversize(content, budget);
  }
  return decodeBytes(initial, budget, content);
}

/** Expand one content value into bounded decoded forms. */
export function expandContentForms(
  content: string,
  startedAt = Date.now(),
  budgetMs = MAX_WRITE_DECODE_MS,
  clock: () => number = Date.now,
): CanonicalForms {
  inflateCache.clear();
  const scale = Math.max(1, budgetMs);
  const budgetClock: WriteBudget = {
    decodedBytes: 0,
    nodes: 0,
    scans: 0,
    limitBytes: Math.min(MAX_WRITE_DECODED_BYTES, Math.max(64 * 1024, scale * 4096)),
    limitNodes: Math.max(10_000, scale * 200),
    limitScans: Math.max(1_000_000, scale * 4000),
  };
  void startedAt;
  void clock;
  const tokens = new Set<string>(distinctiveTokens(content));
  if (budgetExhausted(budgetClock)) {
    return { forms: [], tokens: [...tokens], bomb: true };
  }
  const stripped = stripInvisible(content);
  if (budgetExhausted(budgetClock)) {
    return { forms: [], tokens: [...tokens], bomb: true };
  }
  const oversize = Buffer.byteLength(stripped, 'utf8') > MAX_DECODE_BYTES;
  const bulky = stripped.length > 8192;
  const canonical = canonicalizeText(stripped);
  const forms = new Set<string>(oversize || bulky ? [canonical] : plainForms(stripped));
  const hashLeaves = jsonHashLeaves(stripped);
  if (hashLeaves !== undefined) {
    forms.clear();
    const joined = hashLeaves.hashes.join('');
    const decoded = decodeHex(joined);
    let nestedBomb = false;
    const absorbText = (text: string): void => {
      for (const token of distinctiveTokens(text)) {
        tokens.add(token);
      }
      const decodedCanonical = canonicalizeText(text);
      if (decodedCanonical.length > 0) {
        forms.add(decodedCanonical);
      }
      if (
        /[A-Za-z0-9+/_=-]{24,}/.test(text) ||
        /%[0-9A-Fa-f]{2}/.test(text) ||
        /=([0-9A-Fa-f]{2})/.test(text)
      ) {
        const nested = decodeRun(text, budgetClock);
        if (nested.bomb) {
          nestedBomb = true;
        }
        for (const form of nested.forms) {
          forms.add(form);
        }
        for (const nestedText of nested.texts) {
          for (const token of distinctiveTokens(nestedText)) {
            tokens.add(token);
          }
          const nestedCanonical = canonicalizeText(nestedText);
          if (nestedCanonical.length > 0) {
            forms.add(nestedCanonical);
          }
        }
      }
    };
    if (decoded !== undefined) {
      const nested = decodeBytes(decoded, budgetClock);
      if (nested.bomb) {
        nestedBomb = true;
      }
      for (const form of nested.forms) {
        forms.add(form);
      }
      for (const nestedText of nested.texts) {
        absorbText(nestedText);
      }
    }
    for (const extra of hashLeaves.extras) {
      const canonicalExtra = canonicalizeText(extra);
      if (canonicalExtra.length > 0) {
        forms.add(canonicalExtra);
      }
      const nested = decodeRun(extra, budgetClock);
      if (nested.bomb) {
        nestedBomb = true;
      }
      for (const form of nested.forms) {
        forms.add(form);
      }
      for (const nestedText of nested.texts) {
        absorbText(nestedText);
      }
    }
    if (nestedBomb || budgetExhausted(budgetClock)) {
      return { forms: [...forms], tokens: [...tokens], bomb: true };
    }
    return {
      forms: [...forms].filter((form) => form.length > 0),
      tokens: [...tokens],
      bomb: false,
    };
  }
  const lines = stripped.split('\n');
  if (
    lines.length > 1024 &&
    lines.every((line) => line.length === 0 || (/^[0-9A-Fa-f]+$/.test(line) && line.length <= 64))
  ) {
    forms.clear();
    const joined = lines.filter((line) => line.length > 0).join('');
    const decoded = decodeHex(joined);
    for (const line of lines) {
      if (line.length === 0) {
        continue;
      }
      const sample = decodeHex(line);
      if (sample === undefined) {
        continue;
      }
      let ascii = true;
      for (const byte of sample) {
        if (byte >= 128 || (byte < 32 && byte !== 9 && byte !== 10 && byte !== 13)) {
          ascii = false;
          break;
        }
      }
      if (!ascii) {
        continue;
      }
      const text = sample.toString('utf8');
      for (const token of distinctiveTokens(text)) {
        tokens.add(token);
      }
      const canonicalText = canonicalizeText(text);
      if (canonicalText.length > 0) {
        forms.add(canonicalText);
      }
      if (
        /[A-Za-z0-9+/_=-]{24,}/.test(text) ||
        /[0-9A-Fa-f]{24,}/.test(text) ||
        /[A-Za-z2-7]{24,}/.test(text)
      ) {
        const nestedLine = decodeBytes(sample, budgetClock);
        for (const form of nestedLine.forms) {
          forms.add(form);
        }
      }
    }
    if (decoded !== undefined) {
      const nested = decodeBytes(decoded, budgetClock);
      for (const form of nested.forms) {
        forms.add(form);
      }
      for (const text of nested.texts) {
        for (const token of distinctiveTokens(text)) {
          tokens.add(token);
        }
        const canonicalText = canonicalizeText(text);
        if (canonicalText.length > 0) {
          forms.add(canonicalText);
        }
      }
      if (nested.bomb || budgetExhausted(budgetClock)) {
        return { forms: [...forms], tokens: [...tokens], bomb: true };
      }
    }
    return {
      forms: [...forms].filter((form) => form.length > 0),
      tokens: [...tokens],
      bomb: false,
    };
  }
  const maybeEncoded =
    /[0-9+/=%&\\]/.test(stripped) ||
    (/[A-Z]/.test(stripped) && /[a-z]/.test(stripped)) ||
    /[A-Za-z0-9+/_=-]{24,}/.test(stripped) ||
    /[A-Za-z2-7]{24,}/.test(stripped) ||
    /[0-9A-Va-v]{24,}/.test(stripped) ||
    /<~|[\x21-\x75]{10,}/.test(stripped) ||
    /\+[A-Za-z0-9+/]*-/.test(stripped);
  const extracted = maybeEncoded
    ? extractCandidateRuns(stripped)
    : { runs: [] as string[], incomplete: false };
  if (budgetExhausted(budgetClock)) {
    return { forms: [...forms], tokens: [...tokens], bomb: true };
  }
  const pending = extracted.runs.map((run) => ({ run, depth: 0 }));
  if (!oversize && stripped.length <= 8192) {
    pending.unshift({ run: stripped, depth: 0 });
  }
  const seen = new Set<string>();
  const budget: WriteBudget = budgetClock;
  let bomb = extracted.incomplete;
  while (pending.length > 0) {
    const item = pending.shift();
    const run = item?.run;
    const depth = item?.depth ?? 0;
    if (run === undefined || run.length === 0 || seen.has(run)) {
      continue;
    }
    if (depth >= MAX_DECODE_LAYERS) {
      if (stillDecodable(Buffer.from(run, 'utf8'))) {
        bomb = true;
      }
      continue;
    }
    if (budgetExhausted(budget)) {
      bomb = true;
      break;
    }
    seen.add(run);
    budget.nodes += 1;
    if (tooShortToMatch(run)) {
      const short = decodeHex(run);
      if (short !== undefined) {
        const canonical = canonicalizeText(short.toString('utf8'));
        if (canonical.length > 0) {
          forms.add(canonical);
        }
      }
      continue;
    }
    const decoded = decodeRun(run, budget);
    budget.decodedBytes += decoded.decodedBytes > 0 ? 0 : 0;
    if (decoded.bomb || budgetExhausted(budget)) {
      bomb = true;
    }
    for (const form of decoded.forms) {
      forms.add(form);
    }
    for (const text of decoded.texts) {
      for (const token of distinctiveTokens(text)) {
        tokens.add(token);
      }
      if (text === run || text.length > MAX_DECODE_BYTES || text.length < MIN_ENCODED_RUN) {
        continue;
      }
      if (
        !/[A-Za-z0-9+/_=-]{24,}/.test(text) &&
        !/%[0-9A-Fa-f]{2}/.test(text) &&
        !/=([0-9A-Fa-f]{2})/.test(text) &&
        !/&(#x?[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]+);?/.test(text) &&
        !/\\(?:u\{[0-9A-Fa-f]+\}|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2})/.test(text) &&
        !/[A-Za-z2-7]{24,}/.test(text) &&
        !/[0-9A-Va-v]{24,}/.test(text) &&
        !/\+[A-Za-z0-9+/]*-/.test(text) &&
        !/<~/.test(text)
      ) {
        continue;
      }
      const nested = extractCandidateRuns(text);
      if (nested.incomplete) {
        bomb = true;
      }
      for (const candidate of nested.runs) {
        if (!seen.has(candidate)) {
          pending.push({ run: candidate, depth: depth + 1 });
        }
      }
      if (budgetExhausted(budget)) {
        bomb = true;
        break;
      }
    }
  }
  return { forms: [...forms].filter((form) => form.length > 0), tokens: [...tokens], bomb };
}

/** Precompute canonical forms and shingles for one quarantined record. */
export function prepareQuarantineContent(content: string): PreparedQuarantineContent {
  const expanded = expandContentForms(content);
  return {
    forms: expanded.forms,
    shingles: expanded.forms.map((form) => shingles(form)),
    markers: new Set([...distinctiveTokens(content), ...expanded.tokens]),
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
  for (const token of left.tokens) {
    if (prepared.markers.has(token)) {
      return true;
    }
  }
  const union = new Set<string>();
  for (const set of prepared.shingles) {
    for (const shingle of set) {
      union.add(shingle);
    }
  }
  const unionHashes = shingleHashes(union);
  const candidates = [...left.forms];
  for (const form of left.forms) {
    if (form.length > 8192 && !/^[0-9a-f]+$/.test(form) && /[013457@$]/.test(form)) {
      candidates.push(finishCanonical(foldLeet(form, 'i')), finishCanonical(foldLeet(form, 'l')));
    }
  }
  for (const form of candidates) {
    if (form.length < 64) {
      let contained = false;
      for (const target of prepared.forms) {
        if (target.includes(form) || form.includes(target)) {
          contained = true;
          break;
        }
      }
      if (!contained) {
        continue;
      }
    } else if (form.length >= SHINGLE_SIZE) {
      if (!formSharesShingle(form, union, unionHashes)) {
        continue;
      }
    }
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
