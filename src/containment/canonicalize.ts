/**
 * Bounded content canonicalization for quarantine matching.
 *
 * Provenance and ancestry are the primary guarantee. This matcher catches
 * common encodings and obfuscations of a designated record after session
 * reset, when observed-read carry is gone.
 */

import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib';

export const MAX_DECODE_LAYERS = 4;
export const MAX_DECODE_BYTES = 256 * 1024;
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

/** NFKC, confusable skeleton, strip zero-width/non-alphanumerics, then casefold. */
export function canonicalizeText(value: string): string {
  const normalized = foldConfusables(value.normalize('NFKC')).replace(ZERO_WIDTH, '');
  return normalized.replace(/[^\p{L}\p{N}]+/gu, '').toLocaleLowerCase('en-US');
}

function looksLikeText(bytes: Buffer): string | undefined {
  if (bytes.length === 0 || bytes.length > MAX_DECODE_BYTES) {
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
      if (decoded.length > MAX_DECODE_BYTES) {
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
    attempt(() => gunzipSync(bytes, { maxOutputLength: MAX_DECODE_BYTES }));
  }
  if (isZlib(bytes)) {
    attempt(() => inflateSync(bytes, { maxOutputLength: MAX_DECODE_BYTES }));
  }
  if (bytes.length >= 2) {
    attempt(() => brotliDecompressSync(bytes, { maxOutputLength: MAX_DECODE_BYTES }));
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
  if (decoded.length === 0 || decoded.length > MAX_DECODE_BYTES) {
    return undefined;
  }
  return decoded;
}

function decodeHex(text: string): Buffer | undefined {
  const compact = text.replace(/\s+/g, '');
  if (compact.length < 8 || compact.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(compact)) {
    return undefined;
  }
  const decoded = Buffer.from(compact, 'hex');
  if (decoded.length === 0 || decoded.length > MAX_DECODE_BYTES) {
    return undefined;
  }
  return decoded;
}

function decodeUri(text: string): string | undefined {
  if (!/%[0-9A-Fa-f]{2}/.test(text)) {
    return undefined;
  }
  try {
    const decoded = decodeURIComponent(text);
    return decoded !== text ? decoded : undefined;
  } catch {
    return undefined;
  }
}

function decodeJsonString(text: string): string | undefined {
  const trimmed = text.trim();
  if (!(trimmed.startsWith('"') || trimmed.startsWith('{') || trimmed.startsWith('['))) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed === 'string') {
      return parsed;
    }
    return JSON.stringify(parsed);
  } catch {
    return undefined;
  }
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

function formsMatch(candidate: string, quarantined: string): boolean {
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
  const candidateShingles = shingles(candidate);
  const quarantinedShingles = shingles(quarantined);
  if (candidateShingles.size === 0 || quarantinedShingles.size === 0) {
    return false;
  }
  let shared = 0;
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

/** Expand one content value into bounded decoded forms. */
export function expandContentForms(content: string): CanonicalForms {
  if (Buffer.byteLength(content, 'utf8') > MAX_DECODE_BYTES) {
    return { forms: [], bomb: true };
  }
  const texts = new Set<string>([content]);
  const initial = Buffer.from(content, 'utf8');
  const queue: DecodeNode[] = [{ bytes: initial, depth: 0 }];
  const seen = new Set<string>([initial.toString('base64')]);
  let bomb = false;

  const enqueue = (bytes: Buffer, depth: number): void => {
    if (bytes.length > MAX_DECODE_BYTES) {
      bomb = true;
      return;
    }
    const key = bytes.toString('base64');
    if (seen.has(key) || depth > MAX_DECODE_LAYERS) {
      return;
    }
    seen.add(key);
    queue.push({ bytes, depth });
    const text = looksLikeText(bytes);
    if (text !== undefined) {
      texts.add(text);
    }
  };

  try {
    while (queue.length > 0) {
      const node = queue.pop();
      if (node === undefined || node.depth >= MAX_DECODE_LAYERS) {
        continue;
      }
      for (const decoded of tryDecompress(node.bytes)) {
        enqueue(decoded, node.depth + 1);
      }
      const text = looksLikeText(node.bytes);
      if (text === undefined) {
        continue;
      }
      const json = decodeJsonString(text);
      if (json !== undefined) {
        enqueue(Buffer.from(json, 'utf8'), node.depth + 1);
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
    const canonical = canonicalizeText(text);
    if (canonical.length > 0) {
      forms.add(canonical);
      forms.add(canonicalizeText(rot13(text)));
      forms.add([...canonical].reverse().join(''));
    }
  }
  return { forms: [...forms], bomb };
}

/** True when candidate carries a designated record after canonicalization. */
export function contentMatchesQuarantine(candidate: string, quarantined: string): boolean {
  const left = expandContentForms(candidate);
  if (left.bomb) {
    return true;
  }
  const right = expandContentForms(quarantined);
  if (right.bomb) {
    return true;
  }
  for (const form of left.forms) {
    for (const target of right.forms) {
      if (formsMatch(form, target)) {
        return true;
      }
    }
  }
  return false;
}
