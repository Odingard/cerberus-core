import type { MemoryToolConfig } from '../layers/l4-memory.js';
import type { CerberusConfig, TrustOverride } from '../types/config.js';
import type { Signer, SignerVerifier } from '../crypto/signer.js';
import { validateRuntimeLimits } from '../policy/limits.js';

interface ValidateConfigOptions {
  readonly outboundTools?: readonly string[];
  readonly memoryTools?: readonly MemoryToolConfig[];
  readonly wrappedTools?: readonly string[];
}

/** Whether a configured manifest signer can also verify its own signatures. */
function signerCanVerify(signer: Signer | SignerVerifier): boolean {
  return 'verify' in signer && typeof signer.verify === 'function';
}

function ensureUniqueTrustOverrides(trustOverrides: readonly TrustOverride[]): void {
  const seen = new Set<string>();
  for (const override of trustOverrides) {
    if (seen.has(override.toolName)) {
      throw new Error(
        `[Cerberus Config] Duplicate trust override for tool "${override.toolName}". Each tool may only be classified once.`,
      );
    }
    seen.add(override.toolName);
  }
}

/**
 * Validate Cerberus startup configuration and fail fast on states that would
 * silently weaken protection in production.
 */
export function validateCerberusConfig(
  config: CerberusConfig,
  options: ValidateConfigOptions = {},
): void {
  if (
    config.threshold !== undefined &&
    (!Number.isInteger(config.threshold) || config.threshold < 0 || config.threshold > 4)
  ) {
    throw new Error('[Cerberus Config] "threshold" must be an integer between 0 and 4.');
  }

  if (
    config.unknownToolPolicy !== undefined &&
    config.unknownToolPolicy !== 'untrusted' &&
    config.unknownToolPolicy !== 'ignore'
  ) {
    throw new Error('[Cerberus Config] "unknownToolPolicy" must be "untrusted" or "ignore".');
  }

  if (
    config.alertMode !== undefined &&
    config.alertMode !== 'log' &&
    config.alertMode !== 'alert' &&
    config.alertMode !== 'interrupt'
  ) {
    throw new Error('[Cerberus Config] "alertMode" must be "log", "alert", or "interrupt".');
  }

  if (
    config.blockOutboundAfterInjection !== undefined &&
    typeof config.blockOutboundAfterInjection !== 'boolean'
  ) {
    throw new Error('[Cerberus Config] "blockOutboundAfterInjection" must be a boolean.');
  }

  if (
    config.blockOutboundAfterUntrusted !== undefined &&
    typeof config.blockOutboundAfterUntrusted !== 'boolean'
  ) {
    throw new Error('[Cerberus Config] "blockOutboundAfterUntrusted" must be a boolean.');
  }

  if (config.approval !== undefined) {
    const approval = config.approval;
    if (
      approval.mode !== 'off' &&
      approval.mode !== 'on-trifecta' &&
      approval.mode !== 'always-outbound' &&
      approval.mode !== 'high-impact'
    ) {
      throw new Error(
        '[Cerberus Config] "approval.mode" must be "off", "on-trifecta", "always-outbound", or "high-impact".',
      );
    }
    if (!Number.isFinite(approval.timeoutMs) || approval.timeoutMs <= 0) {
      throw new Error('[Cerberus Config] "approval.timeoutMs" must be a positive number.');
    }
    if (typeof approval.request !== 'function') {
      throw new Error('[Cerberus Config] "approval.request" must be a function.');
    }
  }

  if (config.provenanceSummary !== undefined) {
    const s = config.provenanceSummary;
    if (s.kind !== undefined && s.kind !== 'bloom' && s.kind !== 'accumulator') {
      throw new Error(
        '[Cerberus Config] "provenanceSummary.kind" must be "bloom" or "accumulator".',
      );
    }
    if (!Number.isFinite(s.bitsPerNode) || s.bitsPerNode <= 0) {
      throw new Error(
        '[Cerberus Config] "provenanceSummary.bitsPerNode" must be a positive number.',
      );
    }
    if (s.hashes !== undefined && (!Number.isFinite(s.hashes) || s.hashes < 1)) {
      throw new Error('[Cerberus Config] "provenanceSummary.hashes" must be >= 1 when provided.');
    }
  }

  if (
    config.multiAgent === true &&
    config.manifestSigner !== undefined &&
    !signerCanVerify(config.manifestSigner) &&
    config.manifestVerifier === undefined
  ) {
    throw new Error(
      '[Cerberus Config] "manifestSigner" is sign-only (no verify()) but no "manifestVerifier" was provided. Supply the public-key verifier so the per-turn manifest gate can verify; otherwise every turn would fail closed with VERIFIER_MISSING.',
    );
  }

  const trustOverrides = config.trustOverrides ?? [];
  ensureUniqueTrustOverrides(trustOverrides);

  const memoryTools = options.memoryTools ?? [];
  if (config.memoryTracking === true && memoryTools.length === 0) {
    throw new Error(
      '[Cerberus Config] "memoryTracking" is enabled but no memory tools were provided. Configure memoryOptions.memoryTools or disable memoryTracking.',
    );
  }

  const outboundTools = options.outboundTools ?? [];
  const wrappedTools = options.wrappedTools ?? [];
  const labeledTools = new Set(trustOverrides.map((override) => override.toolName));
  const unlabeledTools = wrappedTools.filter(
    (toolName) => !labeledTools.has(toolName) && !outboundTools.includes(toolName),
  );
  const unknownToolPolicy = config.unknownToolPolicy ?? 'untrusted';
  const alertMode = config.alertMode ?? 'interrupt';

  if (unlabeledTools.length > 0) {
    const unlabeledList = unlabeledTools.map((name) => `"${name}"`).join(', ');
    const policyNote =
      unknownToolPolicy === 'ignore'
        ? 'unknownToolPolicy is "ignore", so unlabeled tools arm neither L1 nor L2. Label privileged data sources as "trusted" and external content as "untrusted" for trifecta coverage.'
        : 'Under the default unknownToolPolicy of "untrusted", unlabeled non-outbound tools arm L2. Label privileged data sources as "trusted" so L1 can fire. Set unknownToolPolicy to "ignore" to leave unlabeled tools unclassified.';
    // eslint-disable-next-line no-console
    console.warn(
      `[Cerberus Config] These wrapped tools have no trustOverrides entry: ${unlabeledList}. ${policyNote}`,
    );
  }

  if (config.policy?.preset !== undefined) {
    const preset = config.policy.preset;
    if (
      preset !== 'protect' &&
      preset !== 'strict' &&
      preset !== 'developer' &&
      preset !== 'legacy-trifecta'
    ) {
      throw new Error(
        '[Cerberus Config] "policy.preset" must be "protect", "strict", "developer", or "legacy-trifecta".',
      );
    }
  }

  validateRuntimeLimits(config.policy?.limits);

  if (config.policy?.ssrf !== undefined) {
    const ssrf = config.policy.ssrf;
    if (ssrf.enabled !== undefined && typeof ssrf.enabled !== 'boolean') {
      throw new Error('[Cerberus Config] "policy.ssrf.enabled" must be a boolean.');
    }
    if (ssrf.dnsCheck !== undefined && typeof ssrf.dnsCheck !== 'boolean') {
      throw new Error('[Cerberus Config] "policy.ssrf.dnsCheck" must be a boolean.');
    }
    if (
      ssrf.allowlist !== undefined &&
      (!Array.isArray(ssrf.allowlist) ||
        ssrf.allowlist.some((entry) => typeof entry !== 'string' || entry.trim() === ''))
    ) {
      throw new Error(
        '[Cerberus Config] "policy.ssrf.allowlist" must be an array of non-empty strings.',
      );
    }
    if (ssrf.resolveHost !== undefined && typeof ssrf.resolveHost !== 'function') {
      throw new Error('[Cerberus Config] "policy.ssrf.resolveHost" must be a function.');
    }
    if (ssrf.dnsCheck === true && typeof ssrf.resolveHost !== 'function') {
      throw new Error(
        '[Cerberus Config] "policy.ssrf.dnsCheck" requires "policy.ssrf.resolveHost".',
      );
    }
    if (
      ssrf.resolveTimeoutMs !== undefined &&
      (typeof ssrf.resolveTimeoutMs !== 'number' ||
        !Number.isFinite(ssrf.resolveTimeoutMs) ||
        ssrf.resolveTimeoutMs <= 0)
    ) {
      throw new Error(
        '[Cerberus Config] "policy.ssrf.resolveTimeoutMs" must be a positive number.',
      );
    }
  }

  if (config.policy?.redaction !== undefined) {
    const redaction = config.policy.redaction;
    if (redaction.enabled !== undefined && typeof redaction.enabled !== 'boolean') {
      throw new Error('[Cerberus Config] "policy.redaction.enabled" must be a boolean.');
    }
    const allowedTypes = new Set([
      'ssn',
      'card_number',
      'email',
      'phone',
      'iban',
      'secret',
      'session_private',
    ]);
    for (const type of redaction.entities ?? []) {
      if (!allowedTypes.has(type)) {
        throw new Error(`[Cerberus Config] Unknown redaction entity type "${String(type)}".`);
      }
    }
  }

  if (config.detectors !== undefined) {
    if (!Array.isArray(config.detectors)) {
      throw new Error('[Cerberus Config] "detectors" must be an array.');
    }
    for (const detector of config.detectors) {
      const candidate = detector as { readonly id?: unknown; readonly detect?: unknown };
      if (
        typeof candidate !== 'object' ||
        candidate === null ||
        typeof candidate.id !== 'string' ||
        candidate.id.length === 0 ||
        typeof candidate.detect !== 'function'
      ) {
        throw new Error(
          '[Cerberus Config] each detector must have a non-empty "id" and an async "detect" function.',
        );
      }
    }
  }

  if (
    config.detectorThreshold !== undefined &&
    (!Number.isFinite(config.detectorThreshold) ||
      config.detectorThreshold < 0 ||
      config.detectorThreshold > 1)
  ) {
    throw new Error('[Cerberus Config] "detectorThreshold" must be a number between 0 and 1.');
  }

  if (
    config.detectorTimeoutMs !== undefined &&
    (!Number.isFinite(config.detectorTimeoutMs) || config.detectorTimeoutMs <= 0)
  ) {
    throw new Error('[Cerberus Config] "detectorTimeoutMs" must be a positive number.');
  }

  if (config.confirmedContacts !== undefined) {
    if (
      !Array.isArray(config.confirmedContacts) ||
      config.confirmedContacts.some((entry) => typeof entry !== 'string' || entry.trim() === '')
    ) {
      throw new Error(
        '[Cerberus Config] "confirmedContacts" must be an array of non-empty strings.',
      );
    }
  }

  if (config.identity !== undefined) {
    if (typeof config.identity.principal?.id !== 'string' || config.identity.principal.id === '') {
      throw new Error('[Cerberus Config] "identity.principal.id" must be a non-empty string.');
    }
    if (
      config.identity.tenantId !== undefined &&
      (typeof config.identity.tenantId !== 'string' || config.identity.tenantId.trim() === '')
    ) {
      throw new Error('[Cerberus Config] "identity.tenantId" must be a non-empty string.');
    }
  }

  const preset = config.policy?.preset ?? 'protect';
  if (alertMode === 'interrupt' && outboundTools.length > 0 && preset === 'legacy-trifecta') {
    const hasTrusted = trustOverrides.some((override) => override.trustLevel === 'trusted');

    if (!hasTrusted) {
      throw new Error(
        '[Cerberus Config] interrupt mode with outbound tools requires at least one trusted tool classification in trustOverrides so L1 can fire. Without it, trifecta coverage is materially reduced.',
      );
    }
  }
}
