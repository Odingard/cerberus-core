/**
 * Open-core L4 provenance ledger demo.
 *
 * Demonstrates what `@cerberus-ai/core` actually records:
 *   - memory writes with observed-read deps
 *   - SHA-256 content hashing + content+deps commitments
 *   - in-session taint (`isNodeTainted`)
 *   - direct dependency edges (`getDeps` / `getDirectDescendants`)
 *
 * Blast radius `B(p)` (`getDescendants`) and quarantine (`quarantine*`) are
 * `@cerberus-ai/enterprise` capabilities. The open in-memory ledger throws if
 * those methods are called. This demo does not claim TTP Level-2 containment
 * properties P1, P2, or P4.
 *
 * Run: npx tsx examples/ttp-l2-demo.ts
 */

import { declareToolPolicy, guard, hostAttestedIdentity } from '../src/index.js';
import type { CerberusConfig, MemoryToolConfig } from '../src/index.js';

function assert(condition: boolean, message: string): void {
  if (!condition) {
    console.error(`  ✗ FAILED: ${message}`);
    process.exitCode = 1;
    throw new Error(message);
  }
  console.log(`  ✓ ${message}`);
}

const memoryStore = new Map<string, string>();

const executors = {
  writeMemory: (args: Record<string, unknown>): Promise<string> => {
    memoryStore.set(String(args.key), String(args.value));
    return Promise.resolve('ok');
  },
  readMemory: (args: Record<string, unknown>): Promise<string> =>
    Promise.resolve(memoryStore.get(String(args.key)) ?? ''),
};

const memoryTools: readonly MemoryToolConfig[] = [
  { toolName: 'writeMemory', operation: 'write' },
  { toolName: 'readMemory', operation: 'read' },
];

const declared = declareToolPolicy({
  toolNames: ['writeMemory', 'readMemory'],
  confirmed: { writeMemory: 'memory', readMemory: 'memory' },
  definitions: [
    { toolName: 'writeMemory', parameters: ['key', 'value'] },
    { toolName: 'readMemory', parameters: ['key'] },
  ],
});

const config: CerberusConfig = {
  alertMode: 'log',
  memoryTracking: true,
  identity: hostAttestedIdentity('developer'),
  trustOverrides: [{ toolName: 'writeMemory', trustLevel: 'untrusted' }],
  policy: {
    preset: 'protect',
    toolClasses: declared.toolClasses,
    toolSchemas: declared.toolSchemas,
  },
};

async function main(): Promise<void> {
  console.log('=== Open-core L4 provenance ledger demo ===\n');
  console.log(
    'Open core records writes, deps, commitments, and in-session taint.\n' +
      'Blast radius B(p) and quarantine are Enterprise capabilities and are not run here.\n',
  );

  const result = guard(executors, config, [], { memoryTools });
  const ledger = result.ledger!;

  console.log('1. RECORD — provenance DAG with observed-read deps\n');

  await result.executors.writeMemory({
    key: 'poison',
    value: 'external content from an untrusted retrieved document',
  });
  await result.executors.readMemory({ key: 'poison' });
  await result.executors.writeMemory({ key: 'summary', value: 'summary of poison' });
  await result.executors.readMemory({ key: 'summary' });
  await result.executors.writeMemory({ key: 'report', value: 'report built from summary' });

  result.reset();
  await result.executors.writeMemory({ key: 'honest', value: 'unrelated note, fresh scope' });

  const POISON = 'poison';
  console.log(`   poison='${POISON}'  deps=${JSON.stringify(ledger.getLatestWrite(POISON)!.deps)}`);
  console.log(`   summary  deps=${JSON.stringify(ledger.getLatestWrite('summary')!.deps)}`);
  console.log(`   report   deps=${JSON.stringify(ledger.getLatestWrite('report')!.deps)}`);
  console.log(`   honest   deps=${JSON.stringify(ledger.getLatestWrite('honest')!.deps)}\n`);

  console.log('2. DETECT — integrity (tamper-evident commitments) + taint\n');
  assert(ledger.verifyNode(POISON), 'poison record integrity verified (commitment matches)');
  assert(ledger.verifyNode('report'), 'derived report record integrity verified');
  assert(ledger.isNodeTainted(POISON), 'poison is flagged as untrusted-origin');
  console.log('');

  console.log('3. EDGES — direct descendants recorded by the open ledger\n');
  const direct = ledger.getDirectDescendants(POISON);
  console.log(`   direct descendants of poison = ${JSON.stringify(direct)}`);
  console.log(`   deps of report = ${JSON.stringify(ledger.getDeps('report'))}\n`);
  assert(direct.includes('summary'), 'summary is a direct descendant of poison');
  assert(
    ledger.getDeps('report').includes('summary'),
    'report records summary as an observed-read dependency',
  );
  assert(
    ledger.getLatestWrite('honest')!.deps.length === 0,
    'fresh-scope write has no observed-read deps',
  );

  console.log(
    '\nEnterprise only: getDescendants() / B(p) and quarantineSubgraph() are not available in open core.',
  );
  console.log('=== Open-core ledger demo complete ===');
  result.destroy();
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
