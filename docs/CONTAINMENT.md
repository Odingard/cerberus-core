# Memory containment (phase 1)

Opt-in quarantine for contaminated memory. Off by default. Existing Cerberus
detection and enforcement stay the same unless `memory.containment.mode` is
`'quarantine'`.

```typescript
import { guard } from '@cerberus-ai/core';

const memory = new Map<string, string>();
const guarded = guard(
  {
    readMemory: async (args) => memory.get(String(args.key)) ?? '',
    writeMemory: async (args) => {
      memory.set(String(args.key), String(args.value));
      return 'ok';
    },
  },
  {
    memoryTracking: true,
    memory: { containment: { mode: 'quarantine' } },
    trustOverrides: [
      { toolName: 'readMemory', trustLevel: 'trusted' },
      { toolName: 'writeMemory', trustLevel: 'trusted' },
    ],
  },
  [],
  {
    memoryTools: [
      { toolName: 'readMemory', operation: 'read' },
      { toolName: 'writeMemory', operation: 'write' },
    ],
  },
);

guarded.containment?.attestRoot('prefs', {
  source: 'HUMAN',
  authority: 'operator',
  digest: '0'.repeat(64),
});
await guarded.executors.writeMemory?.({
  key: 'prefs',
  value: 'metric units',
});
console.log(guarded.containment?.health().healthy);
guarded.destroy();
```

```
true
```

## What phase 1 does

- An L4 cross-session contamination hit, or an explicit operator/detector
  call, designates a seed. The designation records who, why, and when.
- Criticality comes from the stored record. A value on the request is
  ignored. Missing criticality fails closed to `high`.
- The quarantine set is the seed plus transitive descendants on the
  provenance graph (`B(p)`).
- Later writes whose observed dependencies intersect that set are refused
  with `STALE_ANCESTRY` and do not land.
- Reads of quarantined records through guarded memory tools and stores are
  refused with a receipt (`recordId`, `reason`, `designationId`). Clean
  records stay readable.
- With containment on, a contained L4 hit does not raise the session score.
  Only the contaminated reads are blocked. L1, L2, L3, outbound correlation,
  URL egress, and redaction keep their existing behavior. A real exfil
  attempt is still denied.
- A checkpoint or substitute declared **before** the incident can serve a
  quarantined critical key. The returned value is marked as continuity
  output.
- The quarantine log is hash-chained. `verify()` / `health()` recompute
  membership from the log and report a deleted member or a rewritten digest.
- Nonces and designation ids are persisted through the store interface.
  The default store is in-memory.
- Empty-deps writes need a root attestation while containment is on
  (`containment.attestRoot`, or `rootAttestation` on a store write).
- Release is an explicit, logged, authorized action. Agent principals cannot
  designate or release.
- An optional `authorize` hook can refuse a designation so Enterprise can
  later require a signature or a quorum.

## What phase 1 does not do

- No durable ledger. The open store is in-memory unless the host injects
  one.
- No signed designations and no quorum. Those stay in Enterprise phase 2.
- No successor rebuild and no separated verifier.
- Untracked reads never enter the graph, so `B(p)` is only as complete as
  the instrumented memory surface.
- Enabling containment requires `memoryTracking` and declared memory tools.

## Succedent negative-control mapping

| NC             | Succedent control                        | Phase 1                                                                                                          |
| -------------- | ---------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| NC1            | Candidate reuses a quarantined id        | Does not apply: no successor rebuild                                                                             |
| NC2            | Provenance completeness                  | Applies: unresolved ancestry fails closed (`STALE_ANCESTRY`)                                                     |
| NC3            | No admission of quarantine-derived state | Applies: descendants join the set; later derived writes refused                                                  |
| NC4            | Planner self-attestation                 | Does not apply: no recovery planner or verifier                                                                  |
| NC5            | De-quarantine API                        | Applies in adapted form: release exists only as an explicit, logged, authorized action; agent release is refused |
| NC6 / NC6.a    | Agent-originated designation             | Applies: agent principals refused                                                                                |
| NC6.b–f, NC6.h | Signed authority forgery matrix          | Does not apply: open core has no signed authority registry; the `authorize` hook is the Enterprise seam          |
| NC6.d          | Replayed nonce                           | Applies: nonces persist through the store                                                                        |
| NC6.g          | Quorum short                             | Applies only through the optional authorizer hook                                                                |
| NC7            | In-flight write after parent quarantine  | Applies: `STALE_ANCESTRY`                                                                                        |
| NC8            | Unattested empty-deps write              | Applies while containment is on                                                                                  |
| NC9            | ANN query returning a quarantined id     | Does not apply: no vector adapter. LangGraph `search` drops quarantined hits                                     |
| NC10           | LLM write without a prompt manifest      | Does not apply: no prompt-manifest ingress                                                                       |
| NC11           | Replayed write id with altered content   | Does not apply: open-core memory keys are last-write-wins                                                        |

Reproduce the cross-session loop:

```bash
npx tsx examples/containment-e2e.ts
```
