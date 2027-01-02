/** True when every code unit is in the 7-bit ASCII range. */
export function isAscii(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}

/** Lowercase ASCII without allocating when the input is already lowercase ASCII. */
export function asciiLower(value: string): string {
  if (!isAscii(value)) {
    return value.toLowerCase();
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      return value.toLowerCase();
    }
  }
  return value;
}

/** Extract decimal digits. ASCII fast path avoids a regex replace. */
export function digitsOnly(value: string): string {
  if (!isAscii(value)) {
    return value.replace(/\D/g, '');
  }
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      out += value[i];
    }
  }
  return out;
}
