/**
 * Bounded string-keyed cache.
 *
 * Entries are evicted least-recently-used when the entry count or UTF-16
 * byte budget would be exceeded. Oversized keys are not stored.
 */

export interface LruByteCacheOptions {
  readonly maxEntries: number;
  readonly maxBytes: number;
  readonly maxKeyChars: number;
}

export class LruByteCache<V> {
  private readonly entries = new Map<string, { readonly value: V; readonly bytes: number }>();
  private bytes = 0;

  constructor(private readonly options: LruByteCacheOptions) {}

  get(key: string): V | undefined {
    const hit = this.entries.get(key);
    if (hit === undefined) {
      return undefined;
    }
    this.entries.delete(key);
    this.entries.set(key, hit);
    return hit.value;
  }

  set(key: string, value: V, valueBytes: number): void {
    if (key.length > this.options.maxKeyChars) {
      return;
    }
    const bytes = key.length * 2 + valueBytes;
    if (bytes > this.options.maxBytes) {
      return;
    }
    const existing = this.entries.get(key);
    if (existing !== undefined) {
      this.bytes -= existing.bytes;
      this.entries.delete(key);
    }
    while (
      this.entries.size >= this.options.maxEntries ||
      this.bytes + bytes > this.options.maxBytes
    ) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) {
        break;
      }
      const evicted = this.entries.get(oldest);
      this.entries.delete(oldest);
      this.bytes -= evicted?.bytes ?? 0;
    }
    this.entries.set(key, { value, bytes });
    this.bytes += bytes;
  }
}

export function utf16Bytes(value: string): number {
  return value.length * 2;
}
