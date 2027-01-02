/**
 * Differential check: optimized detectors must match the decisions captured
 * from main before the runtime performance changes.
 */

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { computeDecisionSnapshot, type DecisionSnapshot } from '../helpers/decision-corpus.js';

const SNAPSHOT_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'fixtures',
  'decision-snapshot.json',
);

describe('decision differential corpus', () => {
  it('matches the pre-optimization snapshot on attack and benign fixtures', async () => {
    const expected = JSON.parse(readFileSync(SNAPSHOT_PATH, 'utf8')) as DecisionSnapshot;
    const actual = await computeDecisionSnapshot();
    expect(actual.classifiers).toEqual(expected.classifiers);
    expect(actual.toolNames).toEqual(expected.toolNames);
    expect(actual.arguments).toEqual(expected.arguments);
    expect(actual.traces).toEqual(expected.traces);
    expect(actual.redactions).toEqual(expected.redactions);
    expect(actual.inspectOutputs).toEqual(expected.inspectOutputs);
  });
});
