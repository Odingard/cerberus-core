# Code execution contract

## What Cerberus enforces

`createIsolatedCodeRunner()` is the only path where Cerberus itself executes
code. On Linux it:

- probes `unshare --user --map-root-user --net --pid --fork --mount-proc`
- refuses to run if that probe fails
- strips the environment to `PATH`, `HOME`, `TMPDIR`, and `LANG`
- uses a fresh temporary working directory
- enforces a timeout

It does **not** claim filesystem isolation. The host filesystem remains visible.

## What Cerberus does not enforce

Wrapping a customer `runShell` executor does not sandbox that executor.
Cerberus decides whether the call may run, then the host executor runs.
If the host claims container or namespace isolation, it must set:

```typescript
policy: {
  toolContracts: [
    {
      toolName: 'runShell',
      capability: 'execute-code',
      isolation: 'container',
      isolationEvidence: 'runtime:customer-sandbox',
    },
  ],
}
```

Isolation without evidence is treated as `none`.

## Decision rules (protect preset)

- Download-and-execute, reverse shells, destructive filesystem commands,
  privilege escalation, and encoded pipe-to-shell are denied before execution.
- Non-diagnostic execute-code with no credited isolation is held for approval.
- Diagnostic commands with no shell metacharacters may run.
