# Code execution contract

## What Cerberus enforces

`createIsolatedCodeRunner()` is the only path where Cerberus itself executes
code. On Linux it:

- probes a user/mount/network/PID namespace sandbox
- pivot_roots into a tree with read-only `/usr` and a tmpfs work directory
- sets `no_new_privs` before exec
- hides host paths such as `/etc`
- applies memory, CPU, process, and file-descriptor limits
- kills the process group on timeout
- refuses to run if the sandbox probe fails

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
- Non-diagnostic execute-code with no credited isolation is denied.
- Isolation is credited only when Cerberus itself runs the code in a verified sandbox.
- Diagnostic commands with no shell metacharacters may run.
