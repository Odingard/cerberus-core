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
- Approvals require a verified human `approverId` and an HMAC signature
  over the binding hash, nonce, expiry, and approver. Echoing the nonce is
  not enough.
- In `protect` and `strict`, every tool must have a trusted argument schema
  or a verified catalog match. Undeclared arguments fail closed. Common
  connectors ship in a built-in catalog keyed by verified connector
  identity and operation.
- Confidentiality and content trust are independent. Catalog reads such as
  mail, chat history, and repository content can be private and untrusted
  at the same time.
- A private-read schema with no `contentTrust` defaults to untrusted.
- The customer-self email exception applies only when every recipient
  comes from the same structured trusted record with exactly one email,
  and every private value in the message, including subject and
  attachments, belongs to that record. Plain text, untrusted content, and
  unattributed data never authorize a destination. Customer-self does not
  skip the normal outbound checks.
- Hard runtime limits apply before execution. Defaults: 120 calls per
  minute, 1000 calls per principal budget, spend 500, 25 financial
  transactions, 8 sub-agents, delegation depth 3. Counters are keyed by
  principal and root agent, not session id. Sub-agents share the parent
  budget.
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
  signingKey: process.env.CERBERUS_APPROVAL_KEY,
  request: async (req) => {
    const decision = {
      decision: 'approve',
      nonce: req.nonce,
      bindingHash: req.bindingHash,
      approverId: currentUser.id,
      approverKind: 'human',
    };
    return {
      ...decision,
      signature: signApprovalDecision(decision, req.expiresAt, process.env.CERBERUS_APPROVAL_KEY),
    };
  },
}
```

## Runtime limits for the gateway, Python SDK, and MCP proxy

The gateway, Python SDK, and MCP proxy should pass the same principal and
inject one shared `policy.limitStore`. The store's `consume()` method must
be atomic. A new session, a renamed tool, or a delegated child must reuse
that store and the same principal scope. Do not expose a reset API to the
agent.

```typescript
import { createMemoryLimitStore, guard } from '@cerberus-ai/core';

// Single process. A gateway replaces this with shared persistent storage.
const limitStore = createMemoryLimitStore();

guard(executors, {
  identity,
  policy: {
    limitStore,
    limits: { maxCallsPerMinute: 60, maxSpend: 100 },
  },
}, outboundTools);
```

Financial and paid tools must declare an `amount` argument or a trusted
`unitCost`. An unknown or invalid amount is denied.

## Snapshots

Pass the same `snapshotSecret` to every process that exports or imports
state. A fresh guard may import a signed snapshot. An active session
rejects a snapshot with a lower `turnCounter`.
