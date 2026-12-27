/**
 * Bounded decoding of outbound argument encodings.
 *
 * Base64, base64url, URL encoding, and hex are decoded up to a fixed depth
 * and size so private data cannot hide in an attachment. Values that cannot
 * be inspected stay opaque.
 */

const MAX_DECODE_DEPTH = 3;
const MAX_DECODE_CHARS = 65_536;
const MIN_EMBEDDED_BASE64 = 16;

export interface DecodedArgumentText {
  readonly text: string;
  readonly opaque: boolean;
  readonly truncated: boolean;
}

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
    if (match[0].length >= MIN_EMBEDDED_BASE64) {
      found.add(match[0]);
    }
    match = pattern.exec(value);
  }
  return [...found];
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
  if (looksLikeBase64(value)) {
    return decodeBase64(value, false);
  }
  if (looksLikeBase64Url(value)) {
    return decodeBase64(value, true);
  }
  if (looksLikeHex(value)) {
    return decodeHex(value);
  }
  return undefined;
}

function decodeEmbedded(value: string): string[] {
  const decoded: string[] = [];
  for (const candidate of embeddedCandidates(value)) {
    const plain =
      decodeBase64(candidate, false) ?? decodeBase64(candidate, true) ?? decodeHex(candidate);
    if (plain !== undefined && plain !== candidate) {
      decoded.push(plain);
    }
  }
  return decoded;
}

/** Decode one argument string through bounded nested encodings. */
export function decodeArgumentText(value: string): DecodedArgumentText {
  if (value.length > MAX_DECODE_CHARS) {
    return { text: value.slice(0, MAX_DECODE_CHARS), opaque: true, truncated: true };
  }
  let current = value;
  const parts = [value];
  let truncated = false;
  for (let depth = 0; depth < MAX_DECODE_DEPTH; depth += 1) {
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
  const encodedLooking =
    dataUrlPayload(value) !== undefined ||
    looksLikeBase64(value) ||
    looksLikeBase64Url(value) ||
    looksLikeHex(value) ||
    /%[0-9a-fA-F]{2}/.test(value);
  return {
    text: parts.join('\n'),
    opaque: encodedLooking && parts.length === 1,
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
