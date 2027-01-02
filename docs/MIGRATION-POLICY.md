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
  and every private value in the message comes from a field declared
  customer-visible by the trusted catalog or administrator schema.
  Internal notes, balances, free-text description fields, and undeclared
  fields go through the normal outbound policy or require human approval.
  A nested `customer` object plus sibling `orders` is accepted only when
  the nested customer is the same recipient. Plain text, untrusted
  content, and unattributed data never authorize a destination.
  Customer-self does not skip the normal outbound checks.
- Hard runtime limits apply before execution. Defaults: 120 calls per
  minute, 1000 calls in any 24-hour period, spend 500 USD in any 24-hour
  period, 25 financial transactions in any 24-hour period, 8 sub-agents
  in any 24-hour period, delegation depth 3. Daily limits use a rolling
  window, so usage cannot double across a reset. Counters are keyed by
  verified tenant and principal, not session id or root agent name.
  Sub-agents share the parent budget.
- Declared message content, including `subject`, is not treated as an
  identity argument. Impersonation checks use declared identity roles.
- Outbound arguments are inspected uniformly, including array items,
  joined adjacent array items, and object keys. Ordinary words, sentences,
  and UUIDs are treated as text. Base64, unpadded base64, line-wrapped
  base64, base64 data URLs, base64 embedded in a sentence, base64url, URL
  encoding, and hex are decoded with bounded depth and size. Opaque
  content or inspection that exceeds those limits is held or denied when
  private data is present. Outbound sends after untrusted content remain
  held.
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
import { guard } from '@cerberus-ai/core';

const executors = {
  readDatabase: async () => 'ok',
  sendEmail: async () => 'sent',
};
const trustOverrides = [{ toolName: 'readDatabase', trustLevel: 'trusted' as const }];
const outboundTools = ['sendEmail'];
const { executors: secured, destroy } = guard(
  executors,
  { policy: { preset: 'legacy-trifecta' }, trustOverrides },
  outboundTools,
);
console.log(await secured.readDatabase?.({}));
destroy();
```

Use this only while you confirm tool classes, identity, destinations, and
an approval callback.

## Confirm tool classes (small-business path)

```typescript
import {
  confirmToolCapabilities,
  createLocalIdentity,
  guard,
  suggestToolCapabilities,
} from '@cerberus-ai/core';

const executors = {
  readDatabase: async () => 'records',
  fetchPage: async () => 'page',
  sendEmail: async () => 'sent',
};
const trustOverrides = [
  { toolName: 'readDatabase', trustLevel: 'trusted' as const },
  { toolName: 'fetchPage', trustLevel: 'untrusted' as const },
  { toolName: 'sendEmail', trustLevel: 'trusted' as const },
];
const suggestions = suggestToolCapabilities(Object.keys(executors), ['sendEmail']);
const toolClasses = confirmToolCapabilities(suggestions, {
  readDatabase: 'read-private',
  fetchPage: 'read-untrusted',
  sendEmail: 'outbound',
});

const { executors: secured, destroy } = guard(
  executors,
  {
    identity: createLocalIdentity(),
    authorizedDestinations: ['ops.example.com'],
    trustOverrides,
    policy: {
      preset: 'protect',
      toolClasses,
      toolDefinitions: [
        { name: 'readDatabase', capability: 'read-private', argumentNames: [] },
        { name: 'fetchPage', capability: 'read-untrusted', argumentNames: ['url'] },
        { name: 'sendEmail', capability: 'outbound', argumentNames: ['to', 'body'] },
      ],
    },
  },
  ['sendEmail'],
);
console.log(await secured.readDatabase?.({}));
destroy();
```

Unconfirmed tools stay unclassified and are held.

## Approvals

```typescript
import { generateKeyPairSync } from 'node:crypto';
import { createLocalIdentity, guard, signApprovalDecision } from '@cerberus-ai/core';

const pair = generateKeyPairSync('ed25519');
const privateKey = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const verificationKey = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const currentUser = { id: 'human-operator' };

const approval = {
  mode: 'high-impact' as const,
  timeoutMs: 300_000,
  verificationKey,
  authorizedApprovers: [currentUser.id],
  request: async (req: { nonce: string; bindingHash: string; expiresAt?: number }) => {
    const decision = {
      decision: 'approve' as const,
      nonce: req.nonce,
      bindingHash: req.bindingHash,
      approverId: currentUser.id,
      approverKind: 'human' as const,
      approverVerified: true,
    };
    return {
      ...decision,
      signature: signApprovalDecision(decision, req.expiresAt ?? 0, privateKey),
    };
  },
};

const { executors: secured, destroy } = guard(
  {
    sendEmail: async () => 'sent',
  },
  {
    identity: createLocalIdentity(),
    authorizedDestinations: ['ops.example.com'],
    approval,
    policy: {
      toolDefinitions: [
        { name: 'sendEmail', capability: 'outbound', argumentNames: ['to', 'body'] },
      ],
    },
  },
  ['sendEmail'],
);
console.log(await secured.sendEmail?.({ to: 'ops@ops.example.com', body: 'hello' }));
destroy();
```

## Runtime limits for the gateway, Python SDK, and MCP proxy

The gateway, Python SDK, and MCP proxy should pass the same principal and
inject one shared `policy.limitStore`. The store's `consume()` method must
be atomic. A new session, a renamed tool, or a delegated child must reuse
that store and the same tenant and principal scope. Renaming the root
agent must not create a new budget. Persist the rolling event list
returned in `LimitCounters.events`. Do not expose a reset API to the
agent. The gateway supplies the shared persistent store during
integration.

```typescript
import { createLocalIdentity, createMemoryLimitStore, guard } from '@cerberus-ai/core';

const executors = {
  readDatabase: async () => 'ok',
  sendEmail: async () => 'sent',
};
const identity = createLocalIdentity();
const outboundTools = ['sendEmail'];

// Single process. A gateway replaces this with shared persistent storage.
const limitStore = createMemoryLimitStore();

const { executors: secured, destroy } = guard(
  executors,
  {
    identity,
    authorizedDestinations: ['ops.example.com'],
    policy: {
      limitStore,
      limits: { maxCallsPerMinute: 60, maxSpend: 100 },
      toolDefinitions: [
        { name: 'readDatabase', capability: 'read-private', argumentNames: [] },
        { name: 'sendEmail', capability: 'outbound', argumentNames: ['to', 'body'] },
      ],
    },
  },
  outboundTools,
);
console.log(await secured.readDatabase?.({}));
destroy();
```

Financial and paid tools must declare an `amount` argument or a trusted
`unitCost`. Amounts must be finite non-negative numbers or strict decimal
strings. Hex and other ambiguous formats are denied. Currency defaults to
USD; a mismatched currency fails closed. Invalid limit configuration,
including `NaN`, `Infinity`, and negative values, is rejected at startup.

## Snapshots

Pass the same `snapshotSecret` to every process that exports or imports
state. A fresh guard may import a signed snapshot. An active session
rejects a snapshot with a lower `turnCounter`.
