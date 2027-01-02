# Changelog

All notable changes to `@cerberus-ai/core` are documented here. This project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- SSRF and private-network egress policy (`policy.ssrf`). Under `protect`,
  `strict`, and `starter`, URL-bearing tool arguments that target loopback, RFC1918,
  link-local, CGNAT, IPv6 ULA/link-local, unspecified, multicast,
  localhost names, `*.internal`, `*.local`, or cloud metadata hosts are
  denied. Common parser bypasses and non-http schemes (`file:`, `gopher:`,
  `dict:`, `ftp:`) are denied. An allowlist permits legitimate internal
  hosts and matches exactly unless the entry uses `*.example` or
  `.example`. HTTP-capable tool names win over messaging names, so a
  `slack.fetch` body is scanned. An optional DNS check (`dnsCheck` +
  host `resolveHost`) catches public names that resolve to private
  addresses; it is off by default.
- `guardLangGraph()` and `guardCrewAI()` / `guardCrewAICrew()` adapters. Framework
  packages are optional peers, loaded only through `loadLangGraphPeer()` /
  `loadCrewAIPeer()`. Blocked node or tool calls throw `CerberusInterruptError`.
- `discoverProject()` and the `cerberus discover` CLI. Static, read-only inventory
  of agent frameworks, tools, MCP configs, and unguarded trifecta-role tools.
  MCP command and argument output prints the command basename, flag names,
  and one launched package after a known runner. The launched slot is
  secret-checked, and flag names print only when they are in the runner
  table or the common option list. Other positionals are `[REDACTED]` or `[path]`. URL
  userinfo, query values, env assignments, and other config strings are omitted.
- Opt-in `starter` preset for zero-config onboarding: inferred tool roles,
  schemas from framework tool definitions, and `localDeveloperIdentity()`.
  Unknown-role tools are judged by call and result evidence rather than
  tainting the session on the first call. After private data is present, a
  call that echoes that data is denied. After the session is tainted, a
  non-outbound call is allowed only when argument values are free of
  destination-shaped content and private-data echo. A source-host result
  that says the repo is public is untrusted and public; a private or
  unknown result stays private and untrusted. A description cannot
  classify an unknown name as a read. Starter folds Unicode TR39
  confusables whose skeleton is `.`, `/`, or `\` and ends the prose-host
  exemption when another argument leaf canonicalizes to a path segment
  or query token, including percent-encoded, HTML-entity, and
  default-ignorable prefixes. Join pieces use that same canonicalization.
  A sibling token that starts with a path or query marker cancels the
  prose exemption. A host immediately after one or more `/` or `\` is a
  destination, not prose. A `:` followed by digits anywhere in a leaf, a
  port leaf, an `@` userinfo host, and a structured JSON leaf also cancel
  the prose exemption. Middle-dot hosts stay a starter limit, and so
  does a sibling leaf like `col lect`: internal whitespace, no slash,
  and no `?` or `#`.
  `protect` denies those limits.
  The
  default preset for `guard()`
  and `autoGuard()` remains `protect`. Split adapter sessions,
  paraphrased outbound bodies, and a read-named tool that sends to a
  fixed destination with a paraphrased body remain known limits.
- Outbound DLP `redact` effect (`policy.redaction`) that masks SSN, Luhn-valid
  payment cards, email, phone, IBAN, secrets, and session private values.
  Destination rules can redact one sink and allow another. Audit records keep
  entity type and path only.
- `inspectOutput(text, session)` and `guard().inspectOutput()` strip markdown
  images, links, and URLs that carry session private values or point at
  non-allowlisted hosts.
- `declareToolPolicy()`, `schemasFromToolDefinitions()`, and
  `hostAttestedIdentity()` so a first-time `protect` setup can declare
  trusted argument schemas from Zod or JSON Schema without changing what
  the PDP blocks.
- CI executes every TypeScript snippet in `README.md` and
  `docs/MIGRATION-POLICY.md`.
- `sanitizeHandoff(state)` removes hidden characters and injected
  instructions, and redacts secrets, SSNs, and card numbers in state
  passed between agents (OWASP ASI07).
- `createRogueAgentHook({ revoke })` calls the host revoke function once
  after repeated blocked or drifting turns (OWASP ASI10).
- `blockOutboundAfterInjection` and `blockOutboundAfterUntrusted` (both
  off by default, interrupt mode only) deny outbound tools after the
  existing 4.0 PDP checks.
- Multi-agent `spawnAgent` records injection found in handoff context so
  a later unauthorized outbound can be denied.

### Changed

- Injection detection reads text as a model would (invisible, tag, and
  full-width characters) and covers more phrasings.

## [4.0.0]

### Changed

- Major release. Default `guard()` and `autoGuard()` enforce the protect
  preset before every tool call. Unknown tools are held until capability
  declarations are confirmed. See `docs/MIGRATION-POLICY.md`.
- Approvals require a verified human approver. Snapshots are signed and
  cannot roll back an active session.
- Isolated code execution uses a chroot sandbox with resource limits and
  fails closed when isolation is unavailable.

- Every guarded tool call is decided by a pre-execution Policy Decision Point.
  Decisions use caller identity, permissions, tool class, arguments, and
  session history. The Lethal Trifecta correlator remains an input.
- Default policy preset is `protect`. Impersonation, self-grant, and dangerous
  code patterns are denied before execution. High-impact actions that are not
  denied are held for argument-bound approval and fail closed when no approval
  callback is configured.
- Delegation can only reduce a parent agent's tools.
- `policy.preset: 'legacy-trifecta'` restores the 3.2 trifecta-only path.

### Added

- Isolated code runner (`createIsolatedCodeRunner`) with honest capability
  reporting. Linux namespaces are used when available. Filesystem isolation is
  not claimed.
- Host tool-execution contract for isolation claims on customer tools.
- Expanded OWASP Agentic benchmark: shared policy for attack and benign runs,
  variants per category, prevented-only-if-never-executed scoring, false
  positives, and latency.
- Migration notes in `docs/MIGRATION-POLICY.md` and the code-execution
  contract in `docs/CODE-EXECUTION-CONTRACT.md`.

- Reproducible OWASP Agentic Top 10 benchmark in `owasp-agentic-bench/`
  (`npm run owasp-bench`). Results are measured from fixed traces, including
  misses.
- Turn-origin tracking: `guard().setTurnOrigin()` records `{turnId, agentId,
parentAgentId, trigger, triggerTurnId, contentSources}` for each turn.
  Signals and assessments carry the origin as evidence. Omitted origin is
  `unknown` and does not change the verdict. Origins are included in session
  snapshots.
- Argument-bound approval hold (`config.approval`) for guarded outbound calls.
  `on-trifecta` holds a call that would otherwise interrupt; `always-outbound`
  holds every outbound call. Approve releases that exact binding once. Deny,
  timeout, callback error, hash mismatch, mutated arguments, malformed
  decisions, or reused approval blocks. Holds apply only to outbound tools.

- `guard().exportState()` / `importState()` serialize detection session state
  so a session can move between processes without losing history. The snapshot
  is versioned (`SESSION_SNAPSHOT_VERSION = 1`) and includes every
  `DetectionSession` field (Sets as arrays, Maps as entries), per-turn signals,
  the turn counter, assessments, last outcome/incident, and the multi-agent
  delegation graph when present. Import fails closed on an incompatible version
  or an invalid payload and leaves the target guard unchanged.
- Snapshots also include the L4 contamination graph and open provenance-ledger
  records. Dropping that state would let a restored session miss an L4 or
  tainted-edge block. Importing L4 state into a guard that is not tracking
  memory fails closed.
- Intentionally omitted from the snapshot: the memory trace recorder, the
  coverage report, wrapped executors/config, the process-local graph verifier
  (rebound on import from `manifestVerifier` or a matching process signer),
  and durable-ledger production features the open ledger cannot replay
  (quarantine annotations, ancestor summaries, declared-derivation edges).
  Multi-agent restore across processes needs a shared signer/verifier; the
  default signer is process-ephemeral.

## [3.2.0]

### Changed

- `guard()` now defaults `alertMode` to `'interrupt'`. A full Lethal Trifecta
  blocks the outbound call when `alertMode` is omitted. Explicit `'log'` and
  `'alert'` keep their prior behavior. `autoGuard()` still defaults to `'log'`.
- Unlabeled non-outbound tools now default to untrusted for L2
  (`unknownToolPolicy: 'untrusted'`). Their results arm
  `UNTRUSTED_TOKENS_IN_CONTEXT`. Explicit `'trusted'` and `'untrusted'` labels
  still win. L1 still fires for tools marked `'trusted'`. Unlabeled outbound
  tools stay governed by L3 and do not arm L2 from their own result.
- `DEFAULT_THRESHOLD` stays `3`. Pass `threshold: 2` when a deployment wants
  the stricter score.

### Migration

To keep the 3.1.x report-without-blocking behavior and the prior unlabeled-tool
handling, set both options:

```typescript
guard(
  executors,
  {
    alertMode: 'alert',
    unknownToolPolicy: 'ignore',
    trustOverrides,
  },
  outboundTools,
);
```

## [3.1.2]

### Fixed (runtime detection)

- Outbound tools now get the tool-poisoning check, and their responses are
  inspected for untrusted content, injection and secrets. A response that
  completes the trifecta is withheld.
- Tool-poisoning detection now reads parameter descriptions on each call.

### Added

- **Performance reproduction harness** (`npm run bench`). The overhead benchmark
  now ships in the repository so anyone can reproduce the perf numbers against
  the published package: baseline vs. guarded executor latency across the L1→L2→L3
  tool sequence, with regression thresholds that fail the run if overhead exceeds
  budget.

### Changed / Documentation

- Reworked the Performance section and the detection tables to be reproducible
  and free of unscoped claims. Blocking false positives are reported as **counts
  on a named sample** (e.g. `0 / 30` control runs), never as a bare
  "False Positive Rate: 0%".
- Added an explicit reproducibility note:

  > Perf/overhead is reproducible against the shipped package via `npm run bench`.
  > The ≥99.982% specificity (99% CI, 0 blocking FP) headline is a measured
  > property of the enterprise Verdict-Weight governor, reproducible under the
  > research harness and verifiable under diligence — not part of the open package.

## [3.1.1]

Patch release. Package metadata only — no API or behavior changes.

- Repointed the `@cerberus-ai/core` package `homepage` and the README's
  documentation/footer links from the inactive `cerberus.sixsenseenterprise.com`
  site to the public source repository (`github.com/Odingard/cerberus-core`) and
  the live company site (`www.sixsenseenterprise.com`). The enterprise contact
  address is unchanged.

## [3.1.0]

### Added

- Signed delegation authority: time- and purpose-bound authority grants with
  per-edge Ed25519 signing (`enforceGrant`, `canonicalGrant`, `hasGrant`,
  `addSignedAgent`).
- Manifest gate: `verifyManifestBeforeTurn`, `enforceManifestGrantsBeforeTurn`.
- CCP read contracts (typed, types-only on the open surface).
- Zero-config onboarding: `autoGuard()` — auto-wrap + auto-classify +
  observe-only default.

### Notes

- Open detection engine + contracts only. The licensed engine (durable ledger,
  blast-radius, AL3 authorship, OpenTelemetry recorder, enforcement gateways,
  HTTP proxy, Verdict-Weight governor, license/metering) is **not** in this
  package — it ships in the Enterprise tier.
