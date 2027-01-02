import { createHash } from 'node:crypto';

/** SHA-256 hex digest. */
export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

/** Canonical JSON with sorted object keys so digests stay stable. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((entry) => sortValue(entry));
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = sortValue(record[key]);
    }
    return sorted;
  }
  return value;
}

export function chainDigest(
  seq: number,
  kind: string,
  payload: string,
  prevDigest: string,
): string {
  return sha256Hex(canonicalJson({ seq, kind, payload, prevDigest }));
}

export const GENESIS_DIGEST = sha256Hex('cerberus-containment-genesis');

/** Digest that binds a root attestation to one key and one content value. */
export function bindAttestationDigest(nodeId: string, content: string): string {
  return sha256Hex(`${nodeId}\n${content}`);
}
