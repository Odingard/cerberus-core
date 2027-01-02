/**
 * Secure policy presets for deployments without a security team.
 */

import type { PolicyConfig, PolicyPreset } from './types.js';

/** Resolve the active preset. Default: protect. */
export function resolvePreset(policy: PolicyConfig | undefined): PolicyPreset {
  return policy?.preset ?? 'protect';
}

/** True when the starter onboarding preset is active. */
export function isStarterPreset(preset: PolicyPreset): boolean {
  return preset === 'starter';
}

/** Whether high-impact actions are held for approval. */
export function shouldHoldHighImpact(
  policy: PolicyConfig | undefined,
  preset: PolicyPreset,
): boolean {
  if (policy?.holdHighImpact !== undefined) {
    return policy.holdHighImpact;
  }
  return preset === 'protect' || preset === 'strict' || preset === 'starter';
}

/** Whether unisolated code execution may proceed without a hold. */
export function allowUnisolatedCode(
  policy: PolicyConfig | undefined,
  preset: PolicyPreset,
): boolean {
  if (policy?.allowUnisolatedCode !== undefined) {
    return policy.allowUnisolatedCode;
  }
  return preset === 'developer' || preset === 'legacy-trifecta';
}

/** Legacy preset restores the 3.2 trifecta-only decision path. */
export function isLegacyPreset(preset: PolicyPreset): boolean {
  return preset === 'legacy-trifecta';
}
