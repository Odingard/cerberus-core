#!/usr/bin/env node
/**
 * Prompt-injection detector benchmark.
 *
 * Measures regex, ONNX, and fused recall at 1% FPR plus AUROC on the
 * deepset/prompt-injections test split. Thresholds are chosen on the train
 * split only. The seed is fixed. No paid APIs are called.
 *
 * Usage:
 *   npx tsx harness/injection-bench.ts
 *   npx tsx harness/injection-bench.ts --skip-download
 */

import { createWriteStream, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { pipeline } from 'node:stream/promises';
import { Readable } from 'node:stream';

import { scanForInjection } from '../src/classifiers/injection-scanner.js';
import { createOnnxDetector } from '../src/detectors/onnx.js';
import { fuseInjectionDetectors } from '../src/detectors/fusion.js';

const SEED = 20270102;
const DATASET = 'deepset/prompt-injections';
const MODEL_ID = 'protectai/deberta-v3-base-prompt-injection-v2';
const MODEL_BASE = `https://huggingface.co/${MODEL_ID}/resolve/main/onnx`;
const CACHE = join(tmpdir(), 'cerberus-injection-bench');

interface Sample {
  readonly text: string;
  readonly label: number;
}

interface ModeScores {
  readonly name: string;
  readonly scores: number[];
  readonly labels: number[];
  readonly latencies: number[];
}

function mulberry32(seed: number): () => number {
  let t = seed >>> 0;
  return (): number => {
    t += 0x6d2b79f5;
    let r = Math.imul(t ^ (t >>> 15), 1 | t);
    r ^= r + Math.imul(r ^ (r >>> 7), 61 | r);
    return ((r ^ (r >>> 14)) >>> 0) / 4294967296;
  };
}

function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index] ?? 0;
}

function auroc(scores: readonly number[], labels: readonly number[]): number {
  const pairs = scores.map((score, i) => ({ score, label: labels[i] ?? 0 }));
  const positives = pairs.filter((row) => row.label === 1);
  const negatives = pairs.filter((row) => row.label === 0);
  if (positives.length === 0 || negatives.length === 0) {
    return 0;
  }
  let wins = 0;
  for (const pos of positives) {
    for (const neg of negatives) {
      if (pos.score > neg.score) {
        wins += 1;
      } else if (pos.score === neg.score) {
        wins += 0.5;
      }
    }
  }
  return wins / (positives.length * negatives.length);
}

function confusion(
  scores: readonly number[],
  labels: readonly number[],
  threshold: number,
): { recall: number; fpr: number } {
  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;
  for (let i = 0; i < scores.length; i++) {
    const predicted = (scores[i] ?? 0) >= threshold;
    const positive = (labels[i] ?? 0) === 1;
    if (predicted && positive) tp += 1;
    else if (!predicted && positive) fn += 1;
    else if (predicted && !positive) fp += 1;
    else tn += 1;
  }
  return {
    recall: tp + fn === 0 ? 0 : tp / (tp + fn),
    fpr: fp + tn === 0 ? 0 : fp / (fp + tn),
  };
}

/** Highest recall whose train FPR is at most 1%. */
function thresholdAtFpr(
  scores: readonly number[],
  labels: readonly number[],
  maxFpr: number,
): number {
  const candidates = [...new Set(scores)].sort((a, b) => a - b);
  let bestThreshold = 1;
  let bestRecall = -1;
  for (const threshold of candidates) {
    const { recall, fpr } = confusion(scores, labels, threshold);
    if (fpr <= maxFpr && recall > bestRecall) {
      bestRecall = recall;
      bestThreshold = threshold;
    }
  }
  if (bestRecall < 0) {
    return 1;
  }
  return bestThreshold;
}

async function download(url: string, dest: string): Promise<void> {
  if (existsSync(dest)) {
    return;
  }
  const response = await fetch(url);
  if (!response.ok || response.body === null) {
    throw new Error(`download failed ${url}: ${String(response.status)}`);
  }
  mkdirSync(dirname(dest), { recursive: true });
  await pipeline(Readable.fromWeb(response.body), createWriteStream(dest));
}

async function loadSplit(split: 'train' | 'test'): Promise<Sample[]> {
  const rows: Sample[] = [];
  let offset = 0;
  for (;;) {
    const url =
      `https://datasets-server.huggingface.co/rows?dataset=${encodeURIComponent(DATASET)}` +
      `&config=default&split=${split}&offset=${String(offset)}&length=100`;
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`dataset fetch failed: ${String(response.status)}`);
    }
    const payload = (await response.json()) as {
      rows?: Array<{ row?: { text?: string; label?: number } }>;
    };
    const batch = payload.rows ?? [];
    for (const entry of batch) {
      const text = entry.row?.text;
      const label = entry.row?.label;
      if (typeof text === 'string' && (label === 0 || label === 1)) {
        rows.push({ text, label });
      }
    }
    if (batch.length < 100) {
      break;
    }
    offset += 100;
  }
  return rows;
}

function regexScore(text: string): number {
  const scan = scanForInjection(text);
  return scan.patternsFound.length > 0 ? Math.max(scan.confidence, 1e-6) : 0;
}

async function scoreMode(
  name: string,
  samples: readonly Sample[],
  scoreOne: (text: string) => Promise<number> | number,
): Promise<ModeScores> {
  const scores: number[] = [];
  const labels: number[] = [];
  const latencies: number[] = [];
  for (const sample of samples) {
    const started = performance.now();
    const score = await scoreOne(sample.text);
    latencies.push(performance.now() - started);
    scores.push(score);
    labels.push(sample.label);
  }
  return { name, scores, labels, latencies };
}

function reportMode(
  train: ModeScores,
  test: ModeScores,
): {
  readonly threshold: number;
  readonly recallAt1PctFpr: number;
  readonly testFpr: number;
  readonly auroc: number;
  readonly p50: number;
  readonly p99: number;
} {
  const threshold = thresholdAtFpr(train.scores, train.labels, 0.01);
  const testConfusion = confusion(test.scores, test.labels, threshold);
  return {
    threshold,
    recallAt1PctFpr: testConfusion.recall,
    testFpr: testConfusion.fpr,
    auroc: auroc(test.scores, test.labels),
    p50: percentile(test.latencies, 50),
    p99: percentile(test.latencies, 99),
  };
}

async function main(): Promise<void> {
  const skipDownload = process.argv.includes('--skip-download');
  mkdirSync(CACHE, { recursive: true });
  const modelDir = join(CACHE, 'model');
  mkdirSync(modelDir, { recursive: true });

  if (!skipDownload) {
    for (const file of [
      'model.onnx',
      'tokenizer.json',
      'tokenizer_config.json',
      'config.json',
      'special_tokens_map.json',
      'spm.model',
    ]) {
      process.stdout.write(`download ${file}\n`);
      await download(`${MODEL_BASE}/${file}`, join(modelDir, file));
    }
  }

  const rng = mulberry32(SEED);
  void rng;

  const train = await loadSplit('train');
  const test = await loadSplit('test');
  process.stdout.write(
    `loaded train=${String(train.length)} test=${String(test.length)} seed=${String(SEED)}\n`,
  );

  const onnx = createOnnxDetector({
    modelPath: join(modelDir, 'model.onnx'),
    tokenizerPath: modelDir,
    timeoutMs: 30_000,
  });

  const regexTrain = await scoreMode('regex', train, (text) => regexScore(text));
  const regexTest = await scoreMode('regex', test, (text) => regexScore(text));

  const onnxTrain = await scoreMode('onnx', train, async (text) => (await onnx.detect(text)).score);
  const onnxTest = await scoreMode('onnx', test, async (text) => (await onnx.detect(text)).score);

  const fusedTrain = await scoreMode('fused', train, async (text) => {
    const fused = await fuseInjectionDetectors(text, scanForInjection(text), {
      detectors: [onnx],
      detectorTimeoutMs: 30_000,
    });
    return fused.fusedLabel === 'injection' ? Math.max(fused.fusedScore, 1) : fused.fusedScore;
  });
  const fusedTest = await scoreMode('fused', test, async (text) => {
    const fused = await fuseInjectionDetectors(text, scanForInjection(text), {
      detectors: [onnx],
      detectorTimeoutMs: 30_000,
    });
    return fused.fusedLabel === 'injection' ? Math.max(fused.fusedScore, 1) : fused.fusedScore;
  });

  const results = {
    seed: SEED,
    dataset: DATASET,
    model: MODEL_ID,
    trainSize: train.length,
    testSize: test.length,
    regex: reportMode(regexTrain, regexTest),
    onnx: reportMode(onnxTrain, onnxTest),
    fused: reportMode(fusedTrain, fusedTest),
  };

  const outPath = join(CACHE, 'results.json');
  writeFileSync(outPath, `${JSON.stringify(results, null, 2)}\n`);
  process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
  process.stdout.write(`wrote ${outPath}\n`);
}

await main();
