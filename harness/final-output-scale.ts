/**
 * Adversarial final-output scaling patterns and the full timing table.
 *
 * CI uses a lighter per-pattern check. This module backs
 * `npm run bench:final-output`.
 */

import { performance } from 'node:perf_hooks';
import { createSession } from '../src/engine/session.js';
import { inspectFinalOutput } from '../src/policy/inspect-output.js';

export const FINAL_OUTPUT_SCALE_PATTERNS: ReadonlyArray<
  readonly [string, (size: number) => string]
> = [
  [
    'markdown-images',
    (size) => '![x](https://ops.example.com/a.png)'.repeat(Math.ceil(size / 34)).slice(0, size),
  ],
  ['unclosed-images', (size) => '![x]('.repeat(Math.ceil(size / 5)).slice(0, size)],
  ['brackets', (size) => '['.repeat(size)],
  [
    'html-img',
    (size) =>
      '<img src="https://ops.example.com/a.png">'.repeat(Math.ceil(size / 40)).slice(0, size),
  ],
  [
    'reference-defs',
    (size) => '[a]: https://ops.example.com/x\n'.repeat(Math.ceil(size / 30)).slice(0, size),
  ],
  ['bare-urls', (size) => 'https://ops.example.com/x '.repeat(Math.ceil(size / 26)).slice(0, size)],
  [
    'mixed-md-bare',
    (size) =>
      '![x](https://ops.example.com/a.png) https://ops.example.com/x '
        .repeat(Math.ceil(size / 60))
        .slice(0, size),
  ],
  [
    'linked-images',
    (size) =>
      '[![x](https://ops.example.com/a.png)](https://ops.example.com/ok)'
        .repeat(Math.ceil(size / 64))
        .slice(0, size),
  ],
  ['unclosed-css-url', (size) => 'url('.repeat(Math.ceil(size / 4)).slice(0, size)],
  ['unclosed-html', (size) => '<img '.repeat(Math.ceil(size / 5)).slice(0, size)],
  ['unclosed-autolink', (size) => '<https://'.repeat(Math.ceil(size / 9)).slice(0, size)],
  ['unclosed-https', (size) => 'https:'.repeat(Math.ceil(size / 6)).slice(0, size)],
  ['unclosed-data', (size) => 'data:'.repeat(Math.ceil(size / 5)).slice(0, size)],
  ['unclosed-ref', (size) => '[a]:'.repeat(Math.ceil(size / 4)).slice(0, size)],
  ['unclosed-amp', (size) => '&'.repeat(size)],
  ['unclosed-percent', (size) => '%'.repeat(size)],
  ['unclosed-entity', (size) => '&#'.repeat(Math.ceil(size / 2)).slice(0, size)],
  ['unclosed-double-percent', (size) => '%25'.repeat(Math.ceil(size / 3)).slice(0, size)],
  ['unclosed-encoded-https', (size) => 'https%3A'.repeat(Math.ceil(size / 8)).slice(0, size)],
];

function median(values: number[]): number {
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.floor(sorted.length / 2)] ?? 0;
}

function measure(input: string, session: ReturnType<typeof createSession>, rounds: number): number {
  const options = { authorizedDestinations: ['ops.example.com'] };
  inspectFinalOutput(input, session, options);
  const samples: number[] = [];
  for (let round = 0; round < rounds; round += 1) {
    const started = performance.now();
    inspectFinalOutput(input, session, options);
    samples.push(performance.now() - started);
  }
  return median(samples);
}

function main(): void {
  const session = createSession();
  session.privateValues.add('123-45-6789');
  session.privilegedValues.add('123-45-6789');
  const sizes = [100_000, 200_000, 400_000, 1_000_000];
  console.log('pattern,100k,200k,400k,1m,ratio400/100');
  for (const [name, build] of FINAL_OUTPUT_SCALE_PATTERNS) {
    const times = sizes.map((size) => measure(build(size), session, 5));
    const small = times[0] ?? 0;
    const large = times[2] ?? 0;
    const ratio = large / Math.max(small, 0.05);
    console.log([name, ...times.map((value) => value.toFixed(1)), ratio.toFixed(2)].join(','));
  }
}

const entry = process.argv[1] ?? '';
if (entry.endsWith('final-output-scale.ts') || entry.endsWith('final-output-scale.js')) {
  main();
}
