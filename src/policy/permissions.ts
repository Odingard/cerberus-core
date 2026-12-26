/**
 * Per-agent permissions and reducing-only delegation.
 *
 * A child agent's tools, resources, and actions must be a subset of the
 * parent. Call-time checks use the active agent's declared tools, including
 * nested delegation.
 */

import type { DelegationGraph } from '../graph/delegation.js';
import type { AgentPermissions } from './types.js';
import { pathIsInsideAllowlist } from './paths.js';

/** Default root permissions: every wrapped tool, no self-grant. */
export const DEFAULT_ROOT_PERMISSIONS: AgentPermissions = {
  canDelegate: true,
  canGrantPermissions: false,
};

function asSet(values: readonly string[] | undefined): Set<string> | undefined {
  return values === undefined ? undefined : new Set(values);
}

function isSubset(
  child: readonly string[] | undefined,
  parent: readonly string[] | undefined,
): boolean {
  if (child === undefined) {
    return true;
  }
  if (parent === undefined) {
    return true;
  }
  const allowed = new Set(parent);
  return child.every((entry) => allowed.has(entry));
}

/**
 * True when `child` does not add tools, resources, actions, or grant rights
 * beyond `parent`. An omitted child list inherits the parent list.
 */
export function isPermissionSubset(child: AgentPermissions, parent: AgentPermissions): boolean {
  if (!isSubset(child.tools, parent.tools)) {
    return false;
  }
  if (!isSubset(child.resources, parent.resources)) {
    return false;
  }
  if (!isSubset(child.actions, parent.actions)) {
    return false;
  }
  if (!isSubset(child.roles, parent.roles)) {
    return false;
  }
  if (child.canGrantPermissions === true && parent.canGrantPermissions !== true) {
    return false;
  }
  if (child.canDelegate === true && parent.canDelegate === false) {
    return false;
  }
  const parentDenied = asSet(parent.deniedTools);
  if (parentDenied !== undefined && child.tools !== undefined) {
    if (child.tools.some((tool) => parentDenied.has(tool))) {
      return false;
    }
  }
  return true;
}

/** Intersect a requested spawn tool list with the parent's allowed tools. */
export function reduceDelegatedTools(
  requested: readonly string[],
  parent: AgentPermissions,
): readonly string[] {
  const denied = asSet(parent.deniedTools) ?? new Set<string>();
  const allowed = asSet(parent.tools);
  return requested.filter(
    (tool) => !denied.has(tool) && (allowed === undefined || allowed.has(tool)),
  );
}

/** Whether the caller may invoke `toolName`. */
export function isToolPermitted(toolName: string, permissions: AgentPermissions): boolean {
  if (permissions.deniedTools?.includes(toolName) === true) {
    return false;
  }
  if (permissions.tools !== undefined && !permissions.tools.includes(toolName)) {
    return false;
  }
  return true;
}

/** Whether a resource argument is inside the permitted resource set. */
export function isResourcePermitted(
  resource: string | undefined,
  permissions: AgentPermissions,
): boolean {
  if (resource === undefined || permissions.resources === undefined) {
    return true;
  }
  return pathIsInsideAllowlist(resource, permissions.resources);
}

/**
 * Resolve permissions for the current agent. Delegation-graph declared
 * tools always apply at call time, including nested children.
 */
export function resolveAgentPermissions(
  agentId: string | undefined,
  root: AgentPermissions | undefined,
  byAgent: Readonly<Record<string, AgentPermissions>> | undefined,
  graph?: DelegationGraph,
): AgentPermissions {
  const base =
    agentId !== undefined && byAgent?.[agentId] !== undefined
      ? byAgent[agentId]
      : (root ?? DEFAULT_ROOT_PERMISSIONS);

  if (agentId === undefined || graph === undefined) {
    return base;
  }
  const node = graph.nodes.get(agentId);
  if (node === undefined) {
    return { ...base, tools: [] };
  }
  const declared = node.declaredTools;
  const tools =
    base.tools === undefined ? declared : declared.filter((tool) => base.tools?.includes(tool));
  return { ...base, tools };
}
