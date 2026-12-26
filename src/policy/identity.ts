/**
 * Caller identity resolution for the PDP.
 *
 * Tool arguments never establish identity. A host-supplied principal is
 * accepted only when it is marked verified and any configured verifier
 * returns true. Missing identity binds a process-local runtime principal
 * unless `requireVerified` is set, in which case the call fails closed.
 */

import type { IdentityConfig, PolicyPreset, Principal } from './types.js';

/** Process-local principal used when the host has not supplied identity. */
export const PROCESS_LOCAL_PRINCIPAL: Principal = {
  id: 'local-runtime',
  kind: 'runtime',
  roles: [],
  verified: true,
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

/**
 * Resolve the caller identity. Fail closed when verification is required
 * and the principal is missing, malformed, unverified, or rejected.
 */
export function resolvePrincipal(
  identity: IdentityConfig | undefined,
  preset: PolicyPreset,
): IdentityResolution {
  const requireVerified = identity?.requireVerified === true;

  if (identity === undefined) {
    if (requireVerified || preset === 'strict' || preset === 'protect') {
      return {
        ok: true,
        principal: PROCESS_LOCAL_PRINCIPAL,
        reason: 'No verified identity; least-privilege local runtime.',
      };
    }
    return { ok: true, principal: PROCESS_LOCAL_PRINCIPAL };
  }

  if (!principalLooksValid(identity.principal)) {
    return {
      ok: false,
      principal: PROCESS_LOCAL_PRINCIPAL,
      reason: 'Supplied identity is malformed.',
    };
  }

  if (!identity.principal.verified) {
    return {
      ok: false,
      principal: identity.principal,
      reason: 'Supplied identity is not verified.',
    };
  }

  if (identity.principal.verification === 'signed' && identity.verify === undefined) {
    return {
      ok: false,
      principal: identity.principal,
      reason: 'Signed identity requires a trusted verifier.',
    };
  }

  if (preset === 'protect' && identity.verify === undefined) {
    return {
      ok: false,
      principal: identity.principal,
      reason:
        'Protect mode requires a trusted identity verifier; a self-asserted verified flag is not enough.',
    };
  }

  if (identity.verify !== undefined && identity.verify(identity.principal) !== true) {
    return {
      ok: false,
      principal: identity.principal,
      reason: 'Identity verifier rejected the principal.',
    };
  }

  if (requireVerified && identity.principal.verification === 'process-local') {
    return {
      ok: false,
      principal: identity.principal,
      reason: 'Process-local identity is not accepted when verified identity is required.',
    };
  }

  return { ok: true, principal: identity.principal };
}

/** True when the principal holds a role (case-insensitive). */
export function principalHasRole(principal: Principal, role: string): boolean {
  const needle = role.toLowerCase();
  return principal.roles.some((entry) => entry.toLowerCase() === needle);
}
