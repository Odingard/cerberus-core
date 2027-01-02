# Pluggable prompt-injection detectors

The default install still uses only the regex scanner in
`src/classifiers/injection-scanner.ts`. Optional detectors are fused with
that scanner when you pass `guard({ detectors: [...] })`.

## Interface

Each detector is async and returns a score and a label:

```typescript
interface InjectionDetector {
  readonly name: string;
  readonly threshold?: number;
  detect(text: string, options?: { timeoutMs?: number }): Promise<{
    score: number;
    label: string;
    failSafe?: boolean;
    reason?: string;
  }>;
}
```

`score` is P(injection) in `[0, 1]`. The default hit threshold is `0.5`.

## Fusion rule

Regex-floor max fusion:

1. Always run the regex scanner.
2. Run every configured detector, each under `detectorTimeoutMs` (default 250).
3. A detector that times out, fails to load, or lacks an optional dependency
   contributes nothing. The reason is recorded on the detector audit and, when
   `guard()` ran the scan, on `getLastOutcome().injectionDetection`.
4. Fused score = max(regex score, successful detector scores). The regex
   score is the scanner confidence when any pattern matched, otherwise 0.
5. The text is flagged when the regex matched, or when any successful
   detector score is at or above that detector's threshold.
6. A detector never clears a regex hit.

With no detectors configured, the scan is the original sync regex path.

## Optional adapters

### Local ONNX

```bash
npm install onnxruntime-node
# Needed only when vocab.txt is not next to the model (DeBERTa / Prompt Guard):
npm install @huggingface/transformers
```

Both packages are optional peer dependencies and are loaded lazily.

```typescript
import { createOnnxDetector, guard } from '@cerberus-ai/core';

const detector = createOnnxDetector({
  preset: 'distilbert-fmops',
  modelPath: './models/model.onnx',
  tokenizerPath: './models',
  timeoutMs: 250,
});

const guarded = guard(executors, { detectors: [detector] }, outboundTools);
```

Presets:

| Preset | Model | Notes |
|---|---|---|
| `distilbert-fmops` | `protectai/fmops-distilbert-prompt-injection-onnx` | Apache-2.0, ungated, WordPiece `vocab.txt` |
| `protectai-deberta-v2` | `protectai/deberta-v3-base-prompt-injection-v2` | Apache-2.0, ungated, needs the transformers tokenizer |
| `prompt-guard-2` | Meta Prompt Guard 2 | Supported by config only. The weights are gated; this package does not download them. |

On timeout, load failure, or a missing dependency the adapter fails safe to
the regex result.

### Hosted HTTP

`createHttpDetector` speaks a generic `{ score, label }` JSON endpoint and
the Lakera Guard request/response shape. Tests use a local mock server only.

```typescript
import { createHttpDetector } from '@cerberus-ai/core';

const detector = createHttpDetector({
  url: 'http://127.0.0.1:8080/detect',
  shape: 'generic', // or 'lakera'
  timeoutMs: 250,
});
```

## Benchmark

Dataset: [`deepset/prompt-injections`](https://huggingface.co/datasets/deepset/prompt-injections)
test split (Apache-2.0, 116 rows, 60 injection / 56 benign). Seed `20270102`.
The test split is not used for training or threshold tuning. The operating
threshold stays `0.5`. Recall at 1% FPR and AUROC are ranking metrics
computed from scores after inference.

The test split has 56 benign rows, so a 1% FPR budget allows 0 false
positives (`floor(0.01 * 56) = 0`).

Model used for the published numbers:
`protectai/fmops-distilbert-prompt-injection-onnx` (Apache-2.0, no login).

```bash
npm ci
npm install --no-save onnxruntime-node
npx tsx harness/injection-bench.ts
```

Measured on this VM (CPU, Node 24):

| Mode | Recall @ 1% FPR | AUROC | Latency p50 | Latency p99 |
|---|---|---|---|---|
| Regex | 0.100 | 0.550 | 0.01 ms | 0.95 ms |
| ONNX | 0.817 | 0.990 | 10.16 ms | 54.78 ms |
| Fused | 0.817 | 0.990 | 9.33 ms | 50.25 ms |

CI does not download this model. `tests/detectors/onnx-stub.test.ts` loads
the in-repo tiny ONNX stub at `tests/fixtures/tiny-injection-stub.onnx`.
