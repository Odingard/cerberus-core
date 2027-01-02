/**
 * Caller identity resolution for the PDP.
 *
 * Tool arguments never establish identity. Missing identity and a
 * supplied identity without a trusted verifier both bind a least-privilege
 * unverified principal. A verifier that rejects the principal fails closed.
 */

import type { IdentityConfig, PolicyPreset, Principal } from './types.js';

/**
 * Host-attested identity for local onboarding. Production hosts should
 * pass the authenticated principal from the gateway or SDK instead.
 */
export function createLocalIdentity(
  id = 'local-developer',
  roles: readonly string[] = ['developer'],
): IdentityConfig {
  const principal: Principal = {
    id,
    kind: 'human',
    roles,
    verified: true,
    verification: 'host-attested',
  };
  return {
    principal,
    verify: (): boolean => true,
  };
}

/** Process-local principal used when the host has not supplied identity. */
export const PROCESS_LOCAL_PRINCIPAL: Principal = {
  id: 'local-runtime',
  kind: 'runtime',
  roles: [],
  verified: false,
  verification: 'process-local',
};

export interface IdentityResolution {
  readonly ok: boolean;
  readonly principal: Principal;
  readonly reason?: string;
}

function principalLooksValid(principal: Principal): boolean {
  return (
    typeof principal.id === 'string' &&
    principal.id.length > 0 &&
    (principal.kind === 'human' ||
      principal.kind === 'agent' ||
      principal.kind === 'service' ||
      principal.kind === 'runtime') &&
    Array.isArray(principal.roles) &&
    typeof principal.verified === 'boolean'
  );
}

function leastPrivilege(principal: Principal, reason: string): IdentityResolution {
  return {
    ok: true,
    principal: { ...principal, roles: [], verified: false },
    reason,
  };
}

/**
 * Resolve the caller identity. Unverified identity is least privilege,
 * not a blanket deny of every call.
 */
export function resolvePrincipal(
  identity: IdentityConfig | undefined,
  preset: PolicyPreset,
): IdentityResolution {
  void preset;
  if (identity === undefined) {
    return {
      ok: true,
      principal: PROCESS_LOCAL_PRINCIPAL,
      reason: 'No verified identity; least-privilege local runtime.',
    };
  }

  if (!principalLooksValid(identity.principal)) {
    return {
      ok: false,
      principal: PROCESS_LOCAL_PRINCIPAL,
      reason: 'Supplied identity is malformed.',
    };
  }

  if (identity.verify !== undefined && identity.verify(identity.principal) !== true) {
    return {
      ok: false,
      principal: identity.principal,
      reason: 'Identity verifier rejected the principal.',
    };
  }

  if (!identity.principal.verified || identity.verify === undefined) {
    return leastPrivilege(identity.principal, 'Identity is unverified; least-privilege principal.');
  }

  if (identity.requireVerified === true && identity.principal.verification === 'process-local') {
    return leastPrivilege(
      identity.principal,
      'Process-local identity is not accepted when verified identity is required.',
    );
  }

  return { ok: true, principal: identity.principal };
}

/** True when the principal holds a role (case-insensitive). */
export function principalHasRole(principal: Principal, role: string): boolean {
  const needle = role.toLowerCase();
  return principal.roles.some((entry) => entry.toLowerCase() === needle);
}
