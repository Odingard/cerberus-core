# OWASP Agentic Top 10 benchmark

Deterministic, offline replay of fixed tool-call traces against
`@cerberus-ai/core`. No model calls.

```bash
npm ci
npm run owasp-bench
```

The runner prints `@cerberus-ai/core` from `package.json`, executes each
ASI01–ASI10 attack twice (unprotected, current defaults, and pre-Move-1
defaults), checks a benign control, and writes `results.json` and
`results.md`. Two consecutive runs must produce identical `results.json`.

Coverage is reported as measured. Categories that do not assemble a Lethal
Trifecta, or that need controls Cerberus does not apply by default, show up
as misses. The table is the claim.
