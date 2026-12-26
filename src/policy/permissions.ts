/**
 * Per-agent permissions and reducing-only delegation.
 *
 * A child agent's tools, resources, and actions must be a subset of the
 * parent. Agents cannot grant themselves privileges.
 */

import type { AgentPermissions } from './types.js';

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
  return permissions.resources.some(
    (allowed) =>
      resource === allowed ||
      resource.startsWith(`${allowed}/`) ||
      resource.startsWith(`${allowed}.`),
  );
}

/** Resolve permissions for the current agent, falling back to the root set. */
export function resolveAgentPermissions(
  agentId: string | undefined,
  root: AgentPermissions | undefined,
  byAgent: Readonly<Record<string, AgentPermissions>> | undefined,
): AgentPermissions {
  if (agentId !== undefined && byAgent?.[agentId] !== undefined) {
    return byAgent[agentId];
  }
  return root ?? DEFAULT_ROOT_PERMISSIONS;
}
