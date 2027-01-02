import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { DECISION_CORPUS } from './decision-corpus.js';
import { replayCorpus, type CaseDecision } from './replay.js';

const BASELINE_PATH = join(dirname(fileURLToPath(import.meta.url)), 'decision-baseline.json');

describe('runtime decision differential', () => {
  it('matches the pre-optimization corpus verdicts', async () => {
    const expected = JSON.parse(readFileSync(BASELINE_PATH, 'utf8')) as CaseDecision[];
    const actual = await replayCorpus(DECISION_CORPUS);
    expect(actual).toEqual(expected);
    expect(actual.length).toBe(DECISION_CORPUS.length);
    expect(actual.length).toBeGreaterThan(30);
  });
});
