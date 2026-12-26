/**
 * Isolated code runner: namespaces when available, refuse otherwise.
 */

import { describe, it, expect } from 'vitest';
import {
  createIsolatedCodeRunner,
  probeNamespaceIsolation,
} from '../../src/execution/isolation.js';
import { creditedIsolation } from '../../src/execution/contract.js';

describe('isolation contract', () => {
  it('does not credit isolation without host evidence', () => {
    expect(
      creditedIsolation(
        'runShell',
        [{ toolName: 'runShell', capability: 'execute-code', isolation: 'container' }],
        undefined,
      ),
    ).toBe('none');
  });

  it('credits host-declared isolation only with evidence', () => {
    expect(
      creditedIsolation(
        'runShell',
        [
          {
            toolName: 'runShell',
            capability: 'execute-code',
            isolation: 'container',
            isolationEvidence: 'sandbox-profile:default',
          },
        ],
        undefined,
      ),
    ).toBe('none');
  });
});

describe('isolated code runner', () => {
  it('reports the isolation it can actually enforce', async () => {
    const probe = await probeNamespaceIsolation();
    if (probe.level !== 'none') {
      expect(probe.filesystemIsolated).toBe(true);
    }
    if (process.platform === 'linux') {
      expect(probe.level === 'process-namespace' || probe.level === 'none').toBe(true);
    } else {
      expect(probe.level).toBe('none');
    }
  });

  it('runs a diagnostic command inside namespaces when the probe succeeds', async () => {
    const runner = createIsolatedCodeRunner({ timeoutMs: 3000 });
    const probe = await runner.probe();
    if (probe.level === 'none') {
      await expect(runner.run(['uname', '-s'])).rejects.toThrow(/without isolation/);
      return;
    }
    const result = await runner.run(['/bin/uname', '-s']);
    expect(result.timedOut).toBe(false);
    expect(result.exitCode).toBe(0);
    expect(result.stdout.toLowerCase()).toContain('linux');
    expect(result.isolation.networkNamespace).toBe(true);
    expect(result.isolation.filesystemIsolated).toBe(true);
    const hidden = await runner.run(['/bin/cat', '/etc/passwd']);
    expect(hidden.exitCode).not.toBe(0);
  });

  it('cannot read host files or see the old root', async () => {
    const runner = createIsolatedCodeRunner({ timeoutMs: 3000 });
    const probe = await runner.probe();
    if (probe.level === 'none') {
      return;
    }
    const marker = `/tmp/cerberus-host-secret-${String(Date.now())}`;
    const { writeFileSync, unlinkSync } = await import('node:fs');
    writeFileSync(marker, 'host-secret');
    try {
      const leaked = await runner.run(['/bin/cat', marker]);
      expect(leaked.exitCode).not.toBe(0);
      expect(leaked.stdout).not.toContain('host-secret');
      const oldroot = await runner.run(['/bin/ls', '/oldroot']);
      expect(oldroot.exitCode).not.toBe(0);
      const hostname = await runner.run(['/bin/cat', '/etc/hostname']);
      expect(hostname.exitCode).not.toBe(0);
    } finally {
      unlinkSync(marker);
    }
  });

  it('cannot open a network connection when the network namespace is active', async () => {
    const runner = createIsolatedCodeRunner({ timeoutMs: 3000 });
    const probe = await runner.probe();
    if (probe.level === 'none') {
      return;
    }
    const result = await runner.run([
      'python3',
      '-c',
      'import urllib.request; urllib.request.urlopen("http://1.1.1.1", timeout=2)',
    ]);
    expect(result.exitCode).not.toBe(0);
    expect(result.stderr + result.stdout).not.toMatch(/No such file|not found/i);
  });
});
