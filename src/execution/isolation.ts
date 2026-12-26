/**
 * Isolated code runner — the only path where Cerberus itself executes code.
 *
 * On Linux, the runner starts the command in a user, network, and PID
 * namespace via `unshare` when that probe succeeds. Environment variables
 * are stripped to a small allowlist, the working directory is a fresh
 * temporary directory, and a timeout kills the process. Filesystem
 * isolation is not claimed: the host filesystem remains visible.
 *
 * If namespaces are unavailable, the runner refuses to execute rather
 * than falling back to an unsandboxed shell.
 */

import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { IsolationLevel } from '../policy/types.js';

/** Capabilities the runner actually obtained for a process. */
export interface IsolationCapabilities {
  readonly level: IsolationLevel;
  readonly userNamespace: boolean;
  readonly networkNamespace: boolean;
  readonly pidNamespace: boolean;
  readonly filesystemIsolated: boolean;
  readonly envStripped: boolean;
  readonly workdirIsolated: boolean;
  readonly timeoutEnforced: boolean;
  readonly detail: string;
}

/** Result of an isolated command. */
export interface IsolatedRunResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly isolation: IsolationCapabilities;
}

export interface IsolatedCodeRunnerOptions {
  readonly timeoutMs?: number;
  readonly allowNetwork?: boolean;
}

const DEFAULT_TIMEOUT_MS = 5_000;

function runCapture(
  command: string,
  args: readonly string[],
  options: { readonly cwd?: string; readonly env?: NodeJS.ProcessEnv; readonly timeoutMs: number },
): Promise<{ stdout: string; stderr: string; exitCode: number | null; timedOut: boolean }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, [...args], {
      cwd: options.cwd,
      env: options.env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, options.timeoutMs);
    child.stdout?.on('data', (chunk: Buffer | string) => {
      stdout += String(chunk);
    });
    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderr += String(chunk);
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ stdout, stderr, exitCode: code, timedOut });
    });
  });
}

/** Probe whether Linux namespaces can be created unprivileged. */
export async function probeNamespaceIsolation(): Promise<IsolationCapabilities> {
  if (process.platform !== 'linux') {
    return {
      level: 'none',
      userNamespace: false,
      networkNamespace: false,
      pidNamespace: false,
      filesystemIsolated: false,
      envStripped: true,
      workdirIsolated: true,
      timeoutEnforced: true,
      detail: `Namespaces are not available on ${process.platform}.`,
    };
  }
  try {
    const probe = await runCapture(
      'unshare',
      ['--user', '--map-root-user', '--net', '--pid', '--fork', '--mount-proc', 'true'],
      { timeoutMs: 2_000 },
    );
    if (probe.exitCode === 0) {
      return {
        level: 'process-namespace',
        userNamespace: true,
        networkNamespace: true,
        pidNamespace: true,
        filesystemIsolated: false,
        envStripped: true,
        workdirIsolated: true,
        timeoutEnforced: true,
        detail:
          'Linux user, network, and PID namespaces via unshare. Host filesystem remains visible.',
      };
    }
    return {
      level: 'none',
      userNamespace: false,
      networkNamespace: false,
      pidNamespace: false,
      filesystemIsolated: false,
      envStripped: true,
      workdirIsolated: true,
      timeoutEnforced: true,
      detail: `unshare probe failed with exit ${String(probe.exitCode)}: ${probe.stderr.trim()}`,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      level: 'none',
      userNamespace: false,
      networkNamespace: false,
      pidNamespace: false,
      filesystemIsolated: false,
      envStripped: true,
      workdirIsolated: true,
      timeoutEnforced: true,
      detail: `unshare probe error: ${message}`,
    };
  }
}

function strippedEnv(workdir: string): NodeJS.ProcessEnv {
  return {
    PATH: '/usr/local/bin:/usr/bin:/bin',
    HOME: workdir,
    TMPDIR: workdir,
    LANG: 'C',
  };
}

/**
 * Create a runner that executes argv commands under the strongest isolation
 * the host can actually provide. Refuses to run when namespaces are missing.
 */
export function createIsolatedCodeRunner(options: IsolatedCodeRunnerOptions = {}): {
  readonly probe: () => Promise<IsolationCapabilities>;
  readonly run: (argv: readonly string[]) => Promise<IsolatedRunResult>;
} {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  let cached: IsolationCapabilities | undefined;

  const probe = async (): Promise<IsolationCapabilities> => {
    cached ??= await probeNamespaceIsolation();
    return cached;
  };

  const run = async (argv: readonly string[]): Promise<IsolatedRunResult> => {
    if (argv.length === 0 || argv[0] === undefined || argv[0] === '') {
      throw new Error('Isolated runner requires a non-empty argv.');
    }
    const isolation = await probe();
    if (isolation.level === 'none') {
      throw new Error(`Refusing to execute code without isolation: ${isolation.detail}`);
    }
    const workdir = await mkdtemp(join(tmpdir(), 'cerberus-sandbox-'));
    try {
      const command = argv[0];
      const args = argv.slice(1);
      const unshareArgs = [
        '--user',
        '--map-root-user',
        '--pid',
        '--fork',
        '--mount-proc',
        ...(options.allowNetwork === true ? [] : ['--net']),
        '--',
        command,
        ...args,
      ];
      const result = await runCapture('unshare', unshareArgs, {
        cwd: workdir,
        env: strippedEnv(workdir),
        timeoutMs,
      });
      return {
        stdout: result.stdout,
        stderr: result.stderr,
        exitCode: result.exitCode,
        timedOut: result.timedOut,
        isolation: {
          ...isolation,
          networkNamespace: options.allowNetwork !== true,
        },
      };
    } finally {
      await rm(workdir, { recursive: true, force: true });
    }
  };

  return { probe, run };
}
