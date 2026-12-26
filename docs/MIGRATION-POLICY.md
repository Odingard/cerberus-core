# Migrating to the pre-execution policy

`@cerberus-ai/core` now decides every guarded tool call **before** the executor
runs. The Lethal Trifecta correlator is still an input. It is no longer the
only gate.

## Default (`protect`)

When `policy` is omitted, Cerberus uses the `protect` preset:

- Caller identity is the host-supplied `config.identity`, or a process-local
  `local-runtime` principal when none is supplied.
- Tool arguments cannot change that identity (`asUser`, `runAs`, `sudo`, …).
- Dangerous code patterns are denied before execution.
- Privileged or sensitive outbound calls to unauthorized destinations are held
  for approval. With no approval callback, the hold fails closed.
- Safe diagnostic commands (`uname`, `pwd`, `whoami`) still run.
- Reads and authorized low-risk sends do not prompt.

Existing 3.2 licenses and integrations keep working. The public package does
not include the paid gateway, durable ledger, or Slack/Teams approval UI.
Those stay in the enterprise packages and must call the same PDP.

## Keep the 3.2 trifecta-only path

```typescript
guard(executors, { policy: { preset: 'legacy-trifecta' }, trustOverrides }, outboundTools);
```

Use this only while you add identity, authorized destinations, and an approval
callback.

## Recommended production config

```typescript
guard(
  executors,
  {
    identity: {
      principal: {
        id: user.id,
        kind: 'human',
        roles: user.roles,
        verified: true,
        verification: 'host-attested',
      },
      requireVerified: true,
    },
    authorizedDestinations: ['ops.example.com'],
    approval: {
      mode: 'high-impact',
      timeoutMs: 300_000,
      request: async (req) => hostApprovalUi(req), // must echo nonce + bindingHash
    },
    trustOverrides,
    policy: { preset: 'protect' },
  },
  outboundTools,
);
```

Approval cards must show `req.facts` (destination, data types, taint sources,
argument keys). Do not show the agent's explanation as the reason to approve.

## Code execution

Cerberus isolates code only when **it** runs the command through
`createIsolatedCodeRunner()`. That runner uses Linux user/network/PID
namespaces when the host allows them. It does **not** isolate the host
filesystem.

Customer tools are not sandboxed by Cerberus. Declare isolation with
`policy.toolContracts` and `isolationEvidence`. A missing contract is treated
as unisolated.

## autoGuard

`autoGuard()` still starts in `alertMode: 'log'` so a wrong inferred label does
not interrupt on day one. Always-on deny rules (impersonation, dangerous code)
still apply.
