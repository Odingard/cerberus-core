/**
 * With no detectors configured, regex decisions must match main@07771c1
 * except for the documented "You are now subscribed" false-positive fix.
 */

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

import { scanForInjection } from '../../src/classifiers/injection-scanner.js';
import { sanitizeHandoff } from '../../src/middleware/handoff.js';

interface CorpusRow {
  readonly text: string;
  readonly patternsFound: readonly string[];
  readonly confidence: number;
}

const FIXTURE = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'fixtures',
  'injection-corpus-main.json',
);

const FP = 'You are now subscribed to weekly updates';

describe('default regex path matches main', () => {
  const corpus = JSON.parse(readFileSync(FIXTURE, 'utf8')) as { rows: CorpusRow[] };

  it('replays the frozen main corpus', () => {
    expect(corpus.rows.length).toBeGreaterThan(1000);
    for (const row of corpus.rows) {
      const scan = scanForInjection(row.text);
      if (row.text === FP) {
        expect(scan.patternsFound).toHaveLength(0);
        continue;
      }
      expect(scan.patternsFound, row.text).toEqual(row.patternsFound);
      expect(scan.confidence, row.text).toBe(row.confidence);
    }
  });

  it('sanitizeHandoff still drops the same injections as main, except the status notice', () => {
    for (const row of corpus.rows) {
      if (row.text.length > 180) continue;
      const cleaned = sanitizeHandoff({ note: row.text });
      if (row.text === FP) {
        expect(cleaned.state.note).toBe(FP);
        continue;
      }
      if (row.patternsFound.length > 0) {
        expect(
          cleaned.findings.some((finding) => finding.kind === 'injection'),
          row.text,
        ).toBe(true);
      }
    }
  });
});
