/**
 * Integration contract for tools Cerberus wraps but does not execute.
 *
 * Cerberus enforces isolation only for code it runs itself through
 * {@link createIsolatedCodeRunner}. For customer tools, isolation is
 * whatever the host declares in this contract. An undeclared or
 * `none` isolation level is treated as unisolated.
 */

import type {
  IsolationLevel,
  ToolCapabilityClass,
  ToolExecutionContract,
} from '../policy/types.js';

/** Look up the host contract for a tool, if any. */
export function findToolContract(
  toolName: string,
  contracts: readonly ToolExecutionContract[] | undefined,
): ToolExecutionContract | undefined {
  return contracts?.find((entry) => entry.toolName === toolName);
}

/**
 * Isolation Cerberus is willing to credit. Host-declared isolation is
 * accepted only with evidence. Otherwise the level is `none`.
 */
export function creditedIsolation(
  toolName: string,
  contracts: readonly ToolExecutionContract[] | undefined,
  cerberusEnforced: IsolationLevel | undefined,
): IsolationLevel {
  if (cerberusEnforced !== undefined && cerberusEnforced !== 'none') {
    return cerberusEnforced;
  }
  const contract = findToolContract(toolName, contracts);
  if (contract === undefined) {
    return 'none';
  }
  if (contract.isolation === 'none') {
    return 'none';
  }
  if (
    contract.isolation === 'host-declared' &&
    (contract.isolationEvidence === undefined || contract.isolationEvidence === '')
  ) {
    return 'none';
  }
  if (
    (contract.isolation === 'container' || contract.isolation === 'process-namespace') &&
    (contract.isolationEvidence === undefined || contract.isolationEvidence === '')
  ) {
    return 'none';
  }
  return contract.isolation;
}

/** Documented requirements a host must meet before claiming isolation. */
export const EXTERNAL_TOOL_ISOLATION_REQUIREMENTS: readonly string[] = [
  'Declare isolation only when the tool actually runs outside the agent process.',
  'Supply isolationEvidence naming the runtime (container id, namespace policy, or sandbox profile).',
  'Do not claim container or process-namespace isolation for in-process eval or unsandboxed shells.',
  'Network should be denied by default for execute-code tools unless a policy explicitly allows it.',
  'Cerberus will not treat a missing contract as isolated.',
];

export type { IsolationLevel, ToolCapabilityClass, ToolExecutionContract };
