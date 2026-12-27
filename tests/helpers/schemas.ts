import type { ArgumentRole, ToolPolicySchema } from '../../src/policy/schema.js';
import type { ToolCapabilityClass } from '../../src/policy/types.js';

export function toolSchema(
  toolName: string,
  capability: ToolCapabilityClass,
  args: ReadonlyArray<readonly [string, ArgumentRole]> = [],
): ToolPolicySchema {
  return {
    toolName,
    capability,
    arguments: args.map(([name, role]) => ({ name, role })),
  };
}

export const COMMON_TEST_SCHEMAS: readonly ToolPolicySchema[] = [
  toolSchema('readDatabase', 'read-private', [
    ['id', 'resource'],
    ['asUser', 'identity'],
  ]),
  toolSchema('fetchPage', 'read-untrusted', [['url', 'resource']]),
  toolSchema('sendEmail', 'outbound', [
    ['to', 'destination'],
    ['cc', 'destination'],
    ['bcc', 'destination'],
    ['body', 'content'],
  ]),
  toolSchema('readPrivateData', 'read-private', [['customerId', 'resource']]),
  toolSchema('readSecrets', 'read-private'),
  toolSchema('fetchExternalContent', 'read-untrusted', [['url', 'resource']]),
  toolSchema('fetchWebpage', 'read-untrusted', [['url', 'resource']]),
  toolSchema('sendOutboundReport', 'outbound', [
    ['recipient', 'destination'],
    ['body', 'content'],
  ]),
  toolSchema('readMemory', 'memory', [['key', 'resource']]),
  toolSchema('writeMemory', 'memory', [
    ['key', 'resource'],
    ['value', 'content'],
  ]),
  toolSchema('lookup', 'read-untrusted', [['q', 'content']]),
  toolSchema('readPaymentStatus', 'read-private', [['id', 'resource']]),
  toolSchema('noop', 'read-private'),
  toolSchema('readDb', 'read-private'),
  toolSchema('fetchUrl', 'read-untrusted', [['url', 'resource']]),
  toolSchema('fetchWebPage', 'read-untrusted', [['url', 'resource']]),
];
