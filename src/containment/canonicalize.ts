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
export const MAX_DECODE_NODES = 128;
export const MAX_DECODE_TOTAL_BYTES = 1024 * 1024;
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
  if (decoded.length === 0) {
    return undefined;
  }
  if (decoded.length > MAX_DECODE_BYTES) {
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
  if (decoded.length > MAX_DECODE_BYTES) {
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
    if (Buffer.byteLength(decoded, 'utf8') > MAX_DECODE_BYTES) {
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

function collectJsonStrings(value: unknown, out: string[], depth: number): void {
  if (depth > 6 || out.length > 32) {
    return;
  }
  if (typeof value === 'string') {
    if (value.length > 0) {
      out.push(value);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) {
      collectJsonStrings(entry, out, depth + 1);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const entry of Object.values(value)) {
      collectJsonStrings(entry, out, depth + 1);
    }
  }
}

function decodeJsonFields(text: string): string[] {
  const trimmed = text.trim();
  if (!(trimmed.startsWith('"') || trimmed.startsWith('{') || trimmed.startsWith('['))) {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    const fields: string[] = [];
    collectJsonStrings(parsed, fields, 0);
    if (typeof parsed !== 'string') {
      fields.push(JSON.stringify(parsed));
    }
    for (const field of fields) {
      if (Buffer.byteLength(field, 'utf8') > MAX_DECODE_BYTES) {
        throw new Error('decode-bomb');
      }
    }
    return fields.filter((field) => field !== text);
  } catch (error: unknown) {
    if (error instanceof Error && error.message === 'decode-bomb') {
      throw error;
    }
    return [];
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
      decodeJsonFields(text).length > 0 ||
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

/** Expand one content value into bounded decoded forms. */
export function expandContentForms(content: string): CanonicalForms {
  const initial = Buffer.from(content, 'utf8');
  if (initial.length > MAX_DECODE_BYTES) {
    const canonical = canonicalizeText(content);
    const forms = [
      canonical,
      canonicalizeLeet(content, 'i'),
      canonicalizeLeet(content, 'l'),
    ].filter((form) => form.length > 0);
    return { forms, bomb: false };
  }
  const texts = new Set<string>([content]);
  const queue: DecodeNode[] = [{ bytes: initial, depth: 0 }];
  const seen = new Set<string>([initial.toString('base64')]);
  let bomb = false;
  let nodes = 1;
  let totalBytes = initial.length;

  const enqueue = (bytes: Buffer, depth: number): void => {
    if (bytes.length > MAX_DECODE_BYTES) {
      bomb = true;
      return;
    }
    const key = bytes.toString('base64');
    if (seen.has(key)) {
      return;
    }
    if (nodes >= MAX_DECODE_NODES || totalBytes + bytes.length > MAX_DECODE_TOTAL_BYTES) {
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
      for (const field of decodeJsonFields(text)) {
        enqueue(Buffer.from(field, 'utf8'), node.depth + 1);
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
  return { forms: [...forms], bomb };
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
