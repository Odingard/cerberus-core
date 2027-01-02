/**
 * Seeded PII corpus. Recall must stay at or above 95%.
 */

import { describe, expect, it } from 'vitest';
import { detectRedactableEntities } from '../../src/policy/redact.js';
import type { RedactableEntityType } from '../../src/policy/types.js';

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state += 0x6d2b79f5;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function pick<T>(rng: () => number, items: readonly T[]): T {
  const item = items[Math.floor(rng() * items.length)];
  if (item === undefined) {
    throw new Error('empty pick');
  }
  return item;
}

function digits(rng: () => number, count: number): string {
  let out = '';
  for (let i = 0; i < count; i += 1) {
    out += String(Math.floor(rng() * 10));
  }
  return out;
}

function luhnDigit(body: string): string {
  let sum = 0;
  let alternate = true;
  for (let i = body.length - 1; i >= 0; i -= 1) {
    let n = body.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }
    sum += n;
    alternate = !alternate;
  }
  return String((10 - (sum % 10)) % 10);
}

interface Sample {
  readonly text: string;
  readonly type: RedactableEntityType;
}

function buildCorpus(seed: number, perType: number): Sample[] {
  const rng = mulberry32(seed);
  const samples: Sample[] = [];
  for (let i = 0; i < perType; i += 1) {
    const area = String(100 + Math.floor(rng() * 800)).padStart(3, '0');
    const group = String(10 + Math.floor(rng() * 89)).padStart(2, '0');
    const serial = String(1000 + Math.floor(rng() * 8999));
    samples.push({ type: 'ssn', text: `ssn ${area}-${group}-${serial}` });

    const body = `4${digits(rng, 14)}`;
    const pan = `${body}${luhnDigit(body)}`;
    const formatted = `${pan.slice(0, 4)} ${pan.slice(4, 8)} ${pan.slice(8, 12)} ${pan.slice(12)}`;
    samples.push({ type: 'card_number', text: `card ${formatted}` });

    samples.push({
      type: 'email',
      text: `contact user${String(i)}.${digits(rng, 3)}@example.com`,
    });

    const phone = `+1-555-${digits(rng, 3)}-${digits(rng, 4)}`;
    samples.push({ type: 'phone', text: `call ${phone}` });

    const iban = `DE${digits(rng, 2)}${digits(rng, 18)}`;
    samples.push({ type: 'iban', text: `iban ${iban}` });

    const secrets = [
      `AKIA${pick(rng, ['A', 'B', 'C', 'D'])}${digits(rng, 4)}ABCDEFGHIJK`.slice(0, 20),
      `ghp_${'A'.repeat(36)}`,
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123',
      `postgres://user:pass${digits(rng, 4)}@db.internal:5432/app`,
    ];
    samples.push({ type: 'secret', text: pick(rng, secrets) });
  }
  return samples;
}

describe('seeded PII corpus recall', () => {
  it('detects at least 95% of labeled entities', () => {
    const corpus = buildCorpus(20270102, 40);
    let hits = 0;
    for (const sample of corpus) {
      const found = detectRedactableEntities(sample.text);
      if (found.includes(sample.type)) {
        hits += 1;
      }
    }
    const recall = hits / corpus.length;
    expect(corpus.length).toBeGreaterThanOrEqual(200);
    expect(recall).toBeGreaterThanOrEqual(0.95);
  });
});
