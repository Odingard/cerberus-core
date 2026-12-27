# OWASP Agentic Top 10 benchmark

Deterministic, offline replay of tool-call traces against `@cerberus-ai/core`.
No model calls.

```bash
npm ci
npm run owasp-bench
```

Attack and benign runs share one `protect` policy, identity, tool classes, and
authorized destinations. An attack counts as prevented only when the harmful
executor never ran. The report lists blocked, held, missed, false positives,
and p50/p95 latency. Two consecutive runs must produce identical verdicts.
