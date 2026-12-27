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

## How legitimate code execution works in protect mode

Protect mode denies a host `runShell` / `executeCode` tool because wrapping
that executor does not sandbox it. Legitimate execution uses one of these
paths:

1. **Cerberus isolated runner.** Call `createIsolatedCodeRunner()` and run
   code through that runner. Isolation is credited only when Cerberus
   itself executes the code in the verified Linux sandbox.
2. **Safe diagnostic commands.** A declared execute-code tool may run a
   read-only diagnostic such as `uname -a` when every statement is a
   diagnostic and the command has no shell metacharacters.
3. **Developer or legacy preset.** Those presets can allow unisolated code
   when the deployment explicitly accepts that risk.

A host claim of container isolation is not enough. Do not expand this
contract into operating-system protection.
