# Migrating to 4.0.0

4.0.0 is a major release. Defaults now enforce a pre-execution policy on
every tool call. This document is the migration path. The package is not
published from this change.

## What changed

- Every guarded call is decided before the executor runs.
- Unknown tools are held until an owner confirms a capability declaration.
- Name inference is advisory only. Use `suggestToolCapabilities()` and
  `confirmToolCapabilities()`.
- `autoGuard()` defaults to `alertMode: 'interrupt'`.
- `alertMode: 'log' | 'alert'` no longer disables high-impact holds.
- Approvals require a verified human `approverId`. Echoing the nonce is
  not enough.
- Session snapshots are HMAC-signed (`SESSION_SNAPSHOT_VERSION = 2`).
  Importing an older snapshot into an active session is rejected.
- Authorized destinations are parsed hosts, not substrings.
- Code execution without isolation is denied, except safe diagnostic
  commands whose every statement is a read-only diagnostic.
- `createIsolatedCodeRunner()` chroots into a read-only `/usr` plus tmpfs
  workdir, drops network, and applies resource limits. It fails closed if
  that sandbox cannot be created.

## Keep a temporary compatibility path

```typescript
guard(executors, { policy: { preset: 'legacy-trifecta' }, trustOverrides }, outboundTools);
```

Use this only while you confirm tool classes, identity, destinations, and
an approval callback.

## Confirm tool classes (small-business path)

```typescript
import { suggestToolCapabilities, confirmToolCapabilities, guard } from '@cerberus-ai/core';

const suggestions = suggestToolCapabilities(Object.keys(executors), ['sendEmail']);
const toolClasses = confirmToolCapabilities(suggestions, {
  readDatabase: 'read-private',
  fetchPage: 'read-untrusted',
  sendEmail: 'outbound',
});

guard(executors, { policy: { preset: 'protect', toolClasses }, trustOverrides }, ['sendEmail']);
```

Unconfirmed tools stay unclassified and are held.

## Approvals

```typescript
approval: {
  mode: 'high-impact',
  timeoutMs: 300_000,
  request: async (req) => ({
    decision: 'approve',
    nonce: req.nonce,
    bindingHash: req.bindingHash,
    approverId: currentUser.id,
    approverKind: 'human',
    approverVerified: true,
  }),
}
```

## Snapshots

Pass the same `snapshotSecret` to every process that exports or imports
state. A fresh guard may import a signed snapshot. An active session
rejects a snapshot with a lower `turnCounter`.
