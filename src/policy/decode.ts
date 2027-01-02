/**
 * Bounded decoding of outbound argument encodings.
 *
 * Base64, base64url, URL encoding, and hex are decoded up to a fixed depth
 * and size so private data cannot hide in an attachment. Ordinary words,
 * sentences, and common IDs are inspected as text. Only genuinely encoded
 * content that cannot be decoded is treated as unreadable.
 */

const MAX_DECODE_DEPTH = 3;
const MAX_DECODE_CHARS = 65_536;
const MAX_DECODE_MS = 100;
const MIN_EMBEDDED_BASE64 = 16;
const BASE64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+={0,2}$/u;

export interface DecodedArgumentText {
  readonly text: string;
  readonly opaque: boolean;
  readonly truncated: boolean;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function compact(value: string): string {
  return value.replace(/\s+/g, '');
}

function padBase64(value: string): string {
  const remainder = value.length % 4;
  if (remainder === 0) {
    return value;
  }
  return `${value}${'='.repeat(4 - remainder)}`;
}

function isUuid(value: string): boolean {
  return UUID_RE.test(value.trim());
}

function isOrdinaryWord(value: string): boolean {
  return /^[A-Za-z]+$/.test(value.trim());
}

function hasSentenceSpaces(value: string): boolean {
  return /[^\s]\s+[^\s]/.test(value) && !isLineWrappedEncoded(value);
}

function isLineWrappedEncoded(value: string): boolean {
  const lines = value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length < 2) {
    return false;
  }
  return lines.every((line) => /^[A-Za-z0-9+/_-]+={0,2}$/.test(line));
}

function looksLikeBase64(value: string): boolean {
  const compactValue = compact(value);
  if (compactValue.length < 8 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compactValue)) {
    return false;
  }
  return (
    compactValue.length >= MIN_EMBEDDED_BASE64 ||
    compactValue.includes('=') ||
    /[+/0-9]/.test(compactValue)
  );
}

function looksLikeBase64Url(value: string): boolean {
  const compactValue = compact(value);
  return (
    compactValue.length >= MIN_EMBEDDED_BASE64 &&
    /^[A-Za-z0-9_-]+={0,2}$/.test(compactValue) &&
    /[-_]/.test(compactValue)
  );
}

function looksLikeHex(value: string): boolean {
  const compactValue = compact(value);
  return (
    compactValue.length >= 8 && compactValue.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(compactValue)
  );
}

function decodeBase64(value: string, url: boolean): string | undefined {
  try {
    const compactValue = padBase64(compact(value));
    const normalized = url ? compactValue.replace(/-/g, '+').replace(/_/g, '/') : compactValue;
    const decoded = Buffer.from(normalized, 'base64').toString('utf8');
    if (decoded.length === 0 || decoded.includes('\uFFFD')) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

function decodeHex(value: string): string | undefined {
  try {
    const decoded = Buffer.from(compact(value), 'hex').toString('utf8');
    if (decoded.length === 0 || decoded.includes('\uFFFD')) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

function dataUrlPayload(value: string): string | undefined {
  const match = /^data:[^;,]+;base64,([\s\S]+)$/i.exec(value.trim());
  return match?.[1];
}

function embeddedCandidates(value: string): string[] {
  const found = new Set<string>();
  const pattern = /[A-Za-z0-9+/_-]{16,}={0,2}/g;
  let match: RegExpExecArray | null = pattern.exec(value);
  while (match !== null) {
    if (match[0].length >= MIN_EMBEDDED_BASE64 && !isUuid(match[0]) && !isOrdinaryWord(match[0])) {
      found.add(match[0]);
    }
    match = pattern.exec(value);
  }
  return [...found];
}

function jwtOrJwsSegments(value: string): string[] | undefined {
  const compactValue = compact(value);
  if (!compactValue.includes('.')) {
    return undefined;
  }
  const parts = compactValue.split('.');
  if (parts.length !== 2 && parts.length !== 3) {
    return undefined;
  }
  for (let index = 0; index < parts.length; index += 1) {
    const part = parts[index] ?? '';
    if (part.length === 0) {
      if (parts.length === 3 && index === parts.length - 1) {
        continue;
      }
      return undefined;
    }
    if (!BASE64URL_SEGMENT_RE.test(part)) {
      return undefined;
    }
  }
  const header = parts[0] ?? '';
  const payload = parts[1] ?? '';
  const joseHeader = header.startsWith('eyJ');
  const longSegments = header.length >= 8 && payload.length >= 8;
  if (!joseHeader && !longSegments) {
    return undefined;
  }
  return parts;
}

function decodeJwtOrJws(value: string): string | undefined {
  const parts = jwtOrJwsSegments(value);
  if (parts === undefined) {
    return undefined;
  }
  const decoded: string[] = [];
  for (const part of parts) {
    if (part.length === 0) {
      continue;
    }
    const plain = decodeBase64(part, true) ?? decodeBase64(part, false);
    if (plain !== undefined && plain !== part) {
      decoded.push(plain);
    }
  }
  return decoded.length > 0 ? decoded.join('\n') : undefined;
}

function decodeCandidate(value: string): string | undefined {
  if (isUuid(value)) {
    return undefined;
  }
  const jwt = decodeJwtOrJws(value);
  if (jwt !== undefined) {
    return jwt;
  }
  const compactValue = compact(value);
  if (
    compactValue.length >= 8 &&
    (/^[A-Za-z0-9+/]+={0,2}$/.test(compactValue) || isLineWrappedEncoded(value))
  ) {
    const decoded = decodeBase64(value, false);
    if (decoded !== undefined) {
      return decoded;
    }
  }
  if (looksLikeBase64Url(value)) {
    return decodeBase64(value, true);
  }
  if (looksLikeHex(value) && !isUuid(compact(value))) {
    return decodeHex(value);
  }
  return undefined;
}

function decodeOnce(value: string): string | undefined {
  if (value.length > MAX_DECODE_CHARS) {
    return undefined;
  }
  const dataUrl = dataUrlPayload(value);
  if (dataUrl !== undefined) {
    return decodeBase64(dataUrl, false) ?? decodeBase64(dataUrl, true);
  }
  if (/%[0-9a-fA-F]{2}/.test(value)) {
    try {
      const decoded = decodeURIComponent(value);
      if (decoded !== value) {
        return decoded;
      }
    } catch {
      return undefined;
    }
  }
  if (hasSentenceSpaces(value) && !isLineWrappedEncoded(value)) {
    return undefined;
  }
  const jwt = decodeJwtOrJws(value);
  if (jwt !== undefined) {
    return jwt;
  }
  return decodeCandidate(value);
}

function decodeEmbedded(value: string): string[] {
  const decoded: string[] = [];
  for (const candidate of embeddedCandidates(value)) {
    const plain = decodeCandidate(candidate);
    if (plain !== undefined && plain !== candidate) {
      decoded.push(plain);
    }
  }
  return decoded;
}

function isSuspiciousEncoded(value: string): boolean {
  if (dataUrlPayload(value) !== undefined || /%[0-9a-fA-F]{2}/.test(value)) {
    return true;
  }
  if (isUuid(value) || isOrdinaryWord(value) || hasSentenceSpaces(value)) {
    return false;
  }
  if (isLineWrappedEncoded(value)) {
    return true;
  }
  const jwtParts = jwtOrJwsSegments(value);
  if (jwtParts !== undefined) {
    const header = jwtParts[0] ?? '';
    if (header.startsWith('eyJ')) {
      return true;
    }
    const decoded = decodeJwtOrJws(value);
    if (decoded !== undefined && /(?:^|\n)\s*[{[]/u.test(decoded)) {
      return true;
    }
  }
  const compactValue = compact(value);
  return (
    compactValue.includes('=') ||
    /[+/]/.test(compactValue) ||
    (looksLikeHex(value) && !isUuid(value)) ||
    (looksLikeBase64(value) && /[0-9]/.test(compactValue)) ||
    (looksLikeBase64Url(value) && /[0-9]/.test(compactValue))
  );
}

/** Decode one argument string through bounded nested encodings. */
export function decodeArgumentText(value: string): DecodedArgumentText {
  if (value.length > MAX_DECODE_CHARS) {
    return { text: value.slice(0, MAX_DECODE_CHARS), opaque: true, truncated: true };
  }
  const started = Date.now();
  let current = value;
  const parts = [value];
  let truncated = false;
  for (let depth = 0; depth < MAX_DECODE_DEPTH; depth += 1) {
    if (Date.now() - started > MAX_DECODE_MS) {
      return { text: parts.join('\n'), opaque: true, truncated: true };
    }
    const decoded = decodeOnce(current);
    const embedded = decoded === undefined ? decodeEmbedded(current) : [];
    if (decoded !== undefined && decoded !== current) {
      if (decoded.length > MAX_DECODE_CHARS) {
        return { text: parts.join('\n'), opaque: true, truncated: true };
      }
      parts.push(decoded);
      current = decoded;
      continue;
    }
    if (embedded.length > 0) {
      for (const piece of embedded) {
        if (piece.length > MAX_DECODE_CHARS) {
          truncated = true;
          continue;
        }
        parts.push(piece);
      }
      break;
    }
    break;
  }
  if (Date.now() - started > MAX_DECODE_MS) {
    return { text: parts.join('\n'), opaque: true, truncated: true };
  }
  return {
    text: parts.join('\n'),
    opaque: isSuspiciousEncoded(value) && parts.length === 1,
    truncated,
  };
}

/** Expand argument strings with decoded forms for private-data inspection. */
export function expandArgumentsForInspection(values: readonly string[]): {
  readonly text: string;
  readonly opaque: boolean;
  readonly truncated: boolean;
} {
  const parts: string[] = [];
  let opaque = false;
  let truncated = false;
  for (const value of values) {
    const decoded = decodeArgumentText(value);
    parts.push(decoded.text);
    if (decoded.opaque) {
      opaque = true;
    }
    if (decoded.truncated) {
      truncated = true;
    }
  }
  return { text: parts.join('\n'), opaque, truncated };
}
