export type {
  AuthorizerDecision,
  ContainmentEngine,
  ContainmentHealth,
  ContainmentOptions,
  ContainmentStore,
  ContinuityDeclaration,
  ContinuityServe,
  Designation,
  DesignationAuthorizer,
  DesignationPrincipalKind,
  DesignationRequest,
  DesignationSource,
  QuarantineLogEntry,
  QuarantineReceipt,
  ReadDecision,
  RecordCriticality,
  ReleaseRequest,
  RootAttestation,
  RootAttestationSource,
  StoredRecordMeta,
  WriteAdmissionInput,
} from './types.js';
export {
  createContainmentEngine,
  resolveRootAttestation,
  resolveWriteCriticality,
} from './engine.js';
export { createMemoryContainmentStore } from './store.js';
export {
  ContainmentError,
  formatQuarantineWithhold,
  formatStaleAncestry,
  formatUnattributedWrite,
} from './errors.js';
export { bindAttestationDigest, GENESIS_DIGEST } from './hash.js';
export { MAX_WRITE_DECODE_MS } from './canonicalize.js';
