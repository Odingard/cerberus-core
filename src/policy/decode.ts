/**
 * Bounded decoding of outbound argument encodings.
 *
 * Base64, base64url, URL encoding, and hex are decoded up to a fixed depth
 * and size so private data cannot hide in an attachment. Values that cannot
 * be inspected stay opaque.
 */

const MAX_DECODE_DEPTH = 3;
const MAX_DECODE_CHARS = 65_536;

export interface DecodedArgumentText {
  readonly text: string;
  readonly opaque: boolean;
}

function looksLikeBase64(value: string): boolean {
  return value.length >= 8 && value.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value);
}

function looksLikeBase64Url(value: string): boolean {
  return value.length >= 8 && /^[A-Za-z0-9_-]+={0,2}$/.test(value) && /[-_]/.test(value);
}

function looksLikeHex(value: string): boolean {
  return value.length >= 8 && value.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(value);
}

function decodeBase64(value: string, url: boolean): string | undefined {
  try {
    const normalized = url ? value.replace(/-/g, '+').replace(/_/g, '/') : value;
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
    const decoded = Buffer.from(value, 'hex').toString('utf8');
    if (decoded.length === 0 || decoded.includes('\uFFFD')) {
      return undefined;
    }
    return decoded;
  } catch {
    return undefined;
  }
}

function decodeOnce(value: string): string | undefined {
  if (value.length > MAX_DECODE_CHARS) {
    return undefined;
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

/** Decode one argument string through bounded nested encodings. */
export function decodeArgumentText(value: string): DecodedArgumentText {
  if (value.length > MAX_DECODE_CHARS) {
    return { text: value.slice(0, MAX_DECODE_CHARS), opaque: true };
  }
  let current = value;
  const parts = [value];
  for (let depth = 0; depth < MAX_DECODE_DEPTH; depth += 1) {
    const decoded = decodeOnce(current);
    if (decoded === undefined || decoded === current) {
      break;
    }
    if (decoded.length > MAX_DECODE_CHARS) {
      return { text: parts.join('\n'), opaque: true };
    }
    parts.push(decoded);
    current = decoded;
  }
  const encodedLooking =
    looksLikeBase64(value) ||
    looksLikeBase64Url(value) ||
    looksLikeHex(value) ||
    /%[0-9a-fA-F]{2}/.test(value);
  return {
    text: parts.join('\n'),
    opaque: encodedLooking && parts.length === 1,
  };
}

/** Expand argument strings with decoded forms for private-data inspection. */
export function expandArgumentsForInspection(values: readonly string[]): {
  readonly text: string;
  readonly opaque: boolean;
} {
  const parts: string[] = [];
  let opaque = false;
  for (const value of values) {
    const decoded = decodeArgumentText(value);
    parts.push(decoded.text);
    if (decoded.opaque) {
      opaque = true;
    }
  }
  return { text: parts.join('\n'), opaque };
}
