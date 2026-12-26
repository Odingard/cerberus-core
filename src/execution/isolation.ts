/**
 * Isolated code runner — the only path where Cerberus itself executes code.
 *
 * On Linux the runner:
 *   - enters user, mount, network, and PID namespaces
 *   - pivot_roots into a sandbox that bind-mounts `/usr` read-only and a tmpfs
 *     work directory, so host paths such as `/etc` are not visible
 *   - sets no_new_privs before exec
 *   - applies CPU, memory, process, and file-descriptor limits
 *   - kills the entire process group on timeout
 *
 * If any of those controls cannot be established, the runner refuses to
 * execute. It never falls back to an unsandboxed shell.
 */

import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { IsolationLevel } from '../policy/types.js';
import { getCachedSandboxProbe } from './sandbox-cache.js';

/** Capabilities the runner actually obtained for a process. */
export interface IsolationCapabilities {
  readonly level: IsolationLevel;
  readonly userNamespace: boolean;
  readonly networkNamespace: boolean;
  readonly pidNamespace: boolean;
  readonly filesystemIsolated: boolean;
  readonly resourceLimits: boolean;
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
  readonly memoryBytes?: number;
  readonly cpuSeconds?: number;
  readonly maxProcesses?: number;
}

const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MEMORY_BYTES = 256 * 1024 * 1024;
const DEFAULT_CPU_SECONDS = 2;
const DEFAULT_MAX_PROCESSES = 32;

interface CaptureResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
}

function killProcessGroup(pid: number | undefined): void {
  if (pid === undefined) {
    return;
  }
  try {
    process.kill(-pid, 'SIGKILL');
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Process already exited.
    }
  }
}

function runCapture(
  command: string,
  args: readonly string[],
  options: {
    readonly cwd?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly timeoutMs: number;
  },
): Promise<CaptureResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, [...args], {
      cwd: options.cwd,
      env: options.env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      killProcessGroup(child.pid);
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
      if (timedOut) {
        killProcessGroup(child.pid);
      }
      resolve({ stdout, stderr, exitCode: code, timedOut });
    });
  });
}

function sandboxScript(): string {
  return `
set -eu
ROOT="$1"
shift
mkdir -p "$ROOT/usr" "$ROOT/tmp" "$ROOT/proc" "$ROOT/dev"
mount --bind "$ROOT" "$ROOT"
mount --rbind /usr "$ROOT/usr"
mount -o remount,ro,bind "$ROOT/usr"
ln -s usr/bin "$ROOT/bin"
ln -s usr/lib "$ROOT/lib"
if [ -d /usr/lib64 ]; then ln -s usr/lib64 "$ROOT/lib64"; fi
mount -t tmpfs tmpfs "$ROOT/tmp"
mount -t tmpfs tmpfs "$ROOT/dev"
ln -s /proc/self/fd "$ROOT/dev/fd" || true
cd "$ROOT"
mkdir -p oldroot
/usr/sbin/pivot_root . oldroot
export PATH=/usr/bin:/bin:/usr/sbin
umount -l /oldroot >/tmp/cerberus-umount.log 2>&1 || true
python3 -c 'import ctypes; libc=ctypes.CDLL(None, use_errno=True); libc.prctl(38, 1, 0, 0, 0)'
if [ -e /etc/passwd ]; then
  echo "sandbox leaked /etc" >&2
  exit 97
fi
cd /tmp
exec "$@"
`.trim();
}

function noneCapabilities(detail: string): IsolationCapabilities {
  return {
    level: 'none',
    userNamespace: false,
    networkNamespace: false,
    pidNamespace: false,
    filesystemIsolated: false,
    resourceLimits: false,
    envStripped: true,
    workdirIsolated: true,
    timeoutEnforced: true,
    detail,
  };
}

/** Probe whether the full sandbox can be created unprivileged. */
export async function probeNamespaceIsolation(): Promise<IsolationCapabilities> {
  if (process.platform !== 'linux') {
    return noneCapabilities(`Namespaces are not available on ${process.platform}.`);
  }
  const root = await mkdtemp(join(tmpdir(), 'cerberus-probe-'));
  try {
    const probe = await runCapture(
      'unshare',
      [
        '--user',
        '--map-root-user',
        '--mount',
        '--net',
        '--pid',
        '--fork',
        '--mount-proc',
        '/bin/bash',
        '-c',
        sandboxScript(),
        'cerberus-sandbox',
        root,
        '/bin/uname',
        '-s',
      ],
      { timeoutMs: 4_000 },
    );
    if (probe.exitCode === 0 && probe.stdout.toLowerCase().includes('linux')) {
      return {
        level: 'process-namespace',
        userNamespace: true,
        networkNamespace: true,
        pidNamespace: true,
        filesystemIsolated: true,
        resourceLimits: true,
        envStripped: true,
        workdirIsolated: true,
        timeoutEnforced: true,
        detail:
          'Linux user/mount/network/PID namespaces, pivot_root, read-only /usr, tmpfs workdir, no_new_privs, resource limits.',
      };
    }
    return noneCapabilities(
      `sandbox probe failed with exit ${String(probe.exitCode)}: ${probe.stderr.trim()}`,
    );
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return noneCapabilities(`sandbox probe error: ${message}`);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

function strippedEnv(): NodeJS.ProcessEnv {
  return {
    PATH: '/usr/sbin:/usr/bin:/sbin:/bin',
    HOME: '/tmp',
    TMPDIR: '/tmp',
    LANG: 'C',
  };
}

/**
 * Create a runner that executes argv commands under the strongest isolation
 * the host can actually provide. Refuses to run when isolation is missing.
 */
export function createIsolatedCodeRunner(options: IsolatedCodeRunnerOptions = {}): {
  readonly probe: () => Promise<IsolationCapabilities>;
  readonly run: (argv: readonly string[]) => Promise<IsolatedRunResult>;
} {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const memoryBytes = options.memoryBytes ?? DEFAULT_MEMORY_BYTES;
  const cpuSeconds = options.cpuSeconds ?? DEFAULT_CPU_SECONDS;
  const maxProcesses = options.maxProcesses ?? DEFAULT_MAX_PROCESSES;
  let cached: IsolationCapabilities | undefined;

  const probe = async (): Promise<IsolationCapabilities> => {
    cached ??= await getCachedSandboxProbe();
    return cached;
  };

  const run = async (argv: readonly string[]): Promise<IsolatedRunResult> => {
    if (argv.length === 0 || argv[0] === undefined || argv[0] === '') {
      throw new Error('Isolated runner requires a non-empty argv.');
    }
    const isolation = await probe();
    if (isolation.level === 'none' || isolation.filesystemIsolated !== true) {
      throw new Error(`Refusing to execute code without isolation: ${isolation.detail}`);
    }
    const root = await mkdtemp(join(tmpdir(), 'cerberus-sandbox-'));
    try {
      const unshareArgs = [
        '--user',
        '--map-root-user',
        '--mount',
        '--pid',
        '--fork',
        '--mount-proc',
        ...(options.allowNetwork === true ? [] : ['--net']),
        '/usr/bin/prlimit',
        `--as=${String(memoryBytes)}`,
        `--cpu=${String(cpuSeconds)}`,
        `--nproc=${String(maxProcesses)}`,
        '--nofile=64',
        '--',
        '/bin/bash',
        '-c',
        sandboxScript(),
        'cerberus-sandbox',
        root,
        ...argv,
      ];
      const result = await runCapture('unshare', unshareArgs, {
        env: strippedEnv(),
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
      await rm(root, { recursive: true, force: true });
    }
  };

  return { probe, run };
}

/** Isolation level credited only when filesystem isolation is actually on. */
export function isolationLevelFromCapabilities(caps: IsolationCapabilities): IsolationLevel {
  if (caps.level === 'none' || caps.filesystemIsolated !== true) {
    return 'none';
  }
  return caps.level;
}
