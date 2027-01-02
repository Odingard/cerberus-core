# Pluggable prompt-injection detectors

The default `@cerberus-ai/core` install stays regex-only and adds no runtime
dependency beyond `zod`. Optional detectors run only when you pass
`guard({ detectors: [...] })`.

## Interface

Each detector is async and returns `{ score, label }`:

```typescript
import { guard, createOnnxDetector, createHttpDetector } from '@cerberus-ai/core';

const guarded = guard(executors, {
  detectors: [
    createOnnxDetector({
      modelPath: './models/model.onnx',
      tokenizerPath: './models',
    }),
  ],
  detectorTimeoutMs: 250,
  detectorThreshold: 0.5,
}, ['sendEmail']);
```

`score` is the injection probability in `[0, 1]`. `label` is the model's class
name (`INJECTION`, `SAFE`, `injection`, `benign`, and similar).

## Fusion rule

1. Always run the regex scanner (`scanForInjection`). A regex hit is injection
   even if every detector scores the text as benign.
2. Run each configured detector independently, with `detectorTimeoutMs`
   (default 250).
3. A detector hit is a successful result whose label is injection-like
   (`injection`, `jailbreak`, `unsafe`, `attack`, `malicious`, `label_1`) or
   whose score is at least `detectorThreshold` (default 0.5).
4. On timeout, load failure, missing optional dependency, or any other detector
   error, ignore that detector and keep the regex result. The reason is
   recorded on `getLastOutcome().detectorAudit`.
5. Combined score is the maximum of the regex confidence and every successful
   detector score. Combined label is `injection` when the regex matched or any
   detector hit; otherwise `benign`.
6. If every detector fails, the fused decision equals the regex decision.

With no detectors configured, the guarded path is the same regex scanner as
before. `sanitizeHandoff()` stays regex-only because it is a synchronous API.

## Optional local ONNX adapter

```bash
npm install onnxruntime-node @huggingface/tokenizers
```

These packages are optional peer dependencies and are loaded only when
`createOnnxDetector()` runs.

Download the Apache-2.0 ProtectAI weights (no login):

```bash
mkdir -p models
curl -L -o models/model.onnx \
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/model.onnx
curl -L -o models/tokenizer.json \
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/tokenizer.json
curl -L -o models/tokenizer_config.json \
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/tokenizer_config.json
curl -L -o models/config.json \
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/config.json
curl -L -o models/special_tokens_map.json \
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/special_tokens_map.json
curl -L -o models/spm.model \
  https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/spm.model
```

Meta Prompt Guard 2 is gated. After you obtain a local ONNX export yourself,
pass `modelKind: 'prompt-guard-2'` with the local `modelPath` and
`tokenizerPath`. Cerberus does not download that model.

The first call loads the session and tokenizer. Set `detectorTimeoutMs` high
enough to cover that load, or accept a fail-safe to regex on the first call.

## HTTP adapter

`createHttpDetector({ url, shape: 'lakera' | 'generic', timeoutMs, apiKey })`
posts to a hosted detector. Lakera Guard uses
`{ messages: [{ role: 'user', content }], breakdown: true }`. The generic
shape posts `{ text }` and reads `{ score, label }` or `{ flagged }`.

The HTTP adapter sends `redirect: 'manual'`. Any `3xx` response, opaque
redirect, or final response URL that differs from the configured URL is a
detector failure and fail-safes to the regex decision. Scanned text is posted
only to the configured URL.

Do not put API keys in the repository. Tests use a local mock server only.

## Benchmark

The benchmark uses the Apache-2.0 `deepset/prompt-injections` dataset. The
decision threshold for 1% FPR is chosen on the **train** split and then applied
to the **test** split. The test split is never used for training or tuning.
The seed is `20270102`.

```bash
npm install --no-save onnxruntime-node @huggingface/tokenizers
npm run bench:injection
```

Exact command used for the published numbers:

```bash
npm install --no-save onnxruntime-node @huggingface/tokenizers
npx tsx harness/injection-bench.ts
```

Measured on this Linux VM (Node 24, CPU) with seed `20270102`. Thresholds
were fit on the train split at 1% FPR and then applied to the test split.

| Mode | Recall @ 1% FPR | AUROC | Test FPR | Latency p50 | Latency p99 |
|---|---:|---:|---:|---:|---:|
| Regex only | 0.100 | 0.550 | 0.000 | 0.005 ms | 0.044 ms |
| ONNX (`protectai/deberta-v3-base-prompt-injection-v2`) | 0.350 | 0.901 | 0.000 | 31.0 ms | 116.9 ms |
| Fused (regex OR ONNX) | 0.417 | 0.903 | 0.000 | 33.1 ms | 126.2 ms |

Train size 546, test size 116. The regex scanner is a high-precision heuristic
on this public split, so its recall at 1% FPR is low; the ONNX adapter and the
fused score raise recall without raising test FPR above 1%.

## Limitations

- The default timeout (250 ms) is a safety cap, not a latency SLO. Cold ONNX
  loads can exceed it and fail safe to regex.
- ProtectAI's classifier is English-only and is not recommended for system
  prompts.
- `sanitizeHandoff()` does not run optional detectors.
- Hosted detectors are fail-safe: a timeout or HTTP error does not block by
  itself.
