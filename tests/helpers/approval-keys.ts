import { generateKeyPairSync } from 'node:crypto';

const pair = generateKeyPairSync('ed25519');

export const APPROVAL_PRIVATE_KEY = pair.privateKey
  .export({ type: 'pkcs8', format: 'pem' })
  .toString();
export const APPROVAL_PUBLIC_KEY = pair.publicKey
  .export({ type: 'spki', format: 'pem' })
  .toString();
export const AUTHORIZED_APPROVERS = ['human-operator'] as const;
