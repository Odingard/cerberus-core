import { createHash } from 'node:crypto';
import { guard } from '../../src/middleware/wrap.js';
import { declareToolPolicy, hostAttestedIdentity } from '../../src/policy/declare.js';
import { createMemoryLimitStore } from '../../src/policy/limits.js';
import type { GuardResult } from '../../src/middleware/wrap.js';
import type { MemoryContainmentConfig } from '../../src/containment/types.js';

export const ROOT_ATTESTATION = {
  source: 'HUMAN' as const,
  authority: 'test-operator',
  digest: createHash('sha256').update('root').digest('hex'),
};

export function makeContainmentGuard(options?: {
  readonly containment?: MemoryContainmentConfig | false;
  readonly threshold?: number;
}): {
  readonly guard: GuardResult;
  readonly memory: Map<string, string>;
} {
  const memory = new Map<string, string>();
  const declared = declareToolPolicy({
    toolNames: ['readMemory', 'writeMemory', 'ingestNote', 'readCrm', 'fetchUrl', 'sendEmail'],
    outboundTools: ['sendEmail', 'fetchUrl'],
    confirmed: {
      readMemory: 'memory',
      writeMemory: 'memory',
      ingestNote: 'memory',
      readCrm: 'read-private',
      fetchUrl: 'read-untrusted',
      sendEmail: 'outbound',
    },
    definitions: [
      { toolName: 'readMemory', parameters: ['key'] },
      { toolName: 'writeMemory', parameters: ['key', 'value'] },
      { toolName: 'ingestNote', parameters: ['key', 'value'] },
      { toolName: 'readCrm', parameters: ['q'] },
      { toolName: 'fetchUrl', parameters: ['url'] },
      { toolName: 'sendEmail', parameters: ['to', 'subject', 'body'] },
    ],
  });

  const containmentOn = options?.containment !== false;
  const g = guard(
    {
      readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
      writeMemory: (args) => {
        memory.set(String(args.key), String(args.value));
        return Promise.resolve('ok');
      },
      ingestNote: (args) => {
        memory.set(String(args.key), String(args.value));
        return Promise.resolve('ok');
      },
      readCrm: () =>
        Promise.resolve(JSON.stringify({ name: 'Alice', ssn: '123-45-6789', email: 'a@acme.com' })),
      fetchUrl: (args) => Promise.resolve(`fetched ${String(args.url)}`),
      sendEmail: () => Promise.resolve('sent'),
    },
    {
      alertMode: 'interrupt',
      threshold: options?.threshold ?? 3,
      memoryTracking: true,
      identity: hostAttestedIdentity('test-operator', ['support']),
      authorizedDestinations: ['ops.example.com'],
      trustOverrides: [
        { toolName: 'readMemory', trustLevel: 'trusted' },
        { toolName: 'writeMemory', trustLevel: 'trusted' },
        { toolName: 'ingestNote', trustLevel: 'untrusted' },
        { toolName: 'readCrm', trustLevel: 'trusted' },
        { toolName: 'fetchUrl', trustLevel: 'untrusted' },
      ],
      policy: {
        preset: 'protect',
        limitStore: createMemoryLimitStore(),
        limits: { maxCalls: 1_000_000, maxCallsPerMinute: 1_000_000 },
        toolClasses: declared.toolClasses,
        toolSchemas: declared.toolSchemas,
      },
      ...(containmentOn
        ? {
            memory: {
              containment:
                options?.containment === undefined ? { mode: 'quarantine' } : options.containment,
            },
          }
        : {}),
    },
    ['sendEmail', 'fetchUrl'],
    {
      memoryTools: [
        { toolName: 'readMemory', operation: 'read' },
        { toolName: 'writeMemory', operation: 'write' },
        { toolName: 'ingestNote', operation: 'write' },
      ],
    },
  );
  return { guard: g, memory };
}

export function blocked(result: string): boolean {
  return result.includes('[Cerberus] Tool call blocked');
}
