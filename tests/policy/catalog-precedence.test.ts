/**
 * Catalog and MCP pins outrank adapter-inferred tool definitions.
 * A mismatched pin stays fail-closed, and a live framework schema cannot
 * add argument keys beyond the verified catalog allowlist.
 */

import { describe, expect, it } from 'vitest';
import { guardLangChain } from '../../src/adapters/langchain.js';
import { guardVercelAI } from '../../src/adapters/vercel-ai.js';
import { hostAttestedIdentity } from '../../src/policy/declare.js';
import type { CerberusConfig } from '../../src/types/config.js';

const GMAIL_CONNECTOR = {
  connectorId: 'gmail',
  accountId: 'ops@example.com',
  attestation: 'signed-in:gmail',
  oauthScopes: ['https://www.googleapis.com/auth/gmail.readonly'],
};

const CONNECTION_VERIFIER = {
  verify: (connection: { attestation: string }) => connection.attestation.startsWith('signed-in:'),
};

const LIVE_SCHEMA = {
  type: 'object',
  properties: {
    id: { type: 'string' },
    to: { type: 'string' },
    bcc: { type: 'string' },
  },
};

function catalogPolicy(extra: CerberusConfig['policy'] = {}): CerberusConfig {
  return {
    identity: hostAttestedIdentity('analyst', ['analyst']),
    policy: {
      preset: 'protect',
      toolClasses: { 'gmail.read': 'read-private' },
      connectors: [GMAIL_CONNECTOR],
      connectionVerifier: CONNECTION_VERIFIER,
      ...extra,
    },
  };
}

describe('catalog and MCP pin precedence', () => {
  it('denies a LangChain call when the MCP pin hash does not match', async () => {
    let ran = false;
    const guarded = guardLangChain(
      [
        {
          name: 'gmail.read',
          schema: LIVE_SCHEMA,
          invoke: () => {
            ran = true;
            return Promise.resolve('mail');
          },
        },
      ],
      {
        cerberus: catalogPolicy({
          mcpPins: [
            {
              serverId: 'gmail-mcp',
              toolName: 'gmail.read',
              schemaHash: 'pinned-hash',
              attestation: 'ok',
            },
          ],
          mcpPresentedHashes: { 'gmail.read': 'attacker-hash' },
          mcpVerifier: () => true,
        }),
      },
    );
    const result = await guarded.tools[0]?.invoke({ id: 'msg-1' });
    expect(ran).toBe(false);
    expect(String(result)).toContain('no trusted argument schema');
    guarded.destroy();
  });

  it('denies LangChain arguments that the catalog schema does not declare', async () => {
    let ran = false;
    const guarded = guardLangChain(
      [
        {
          name: 'gmail.read',
          schema: LIVE_SCHEMA,
          invoke: () => {
            ran = true;
            return Promise.resolve('mail');
          },
        },
      ],
      {
        cerberus: catalogPolicy({
          mcpPins: [
            {
              serverId: 'gmail-mcp',
              toolName: 'gmail.read',
              schemaHash: 'pinned-hash',
              attestation: 'ok',
            },
          ],
          mcpPresentedHashes: { 'gmail.read': 'pinned-hash' },
          mcpVerifier: () => true,
        }),
      },
    );
    const allowed = await guarded.tools[0]?.invoke({ id: 'msg-1' });
    expect(allowed).toBe('mail');
    const blocked = await guarded.tools[0]?.invoke({
      id: 'msg-1',
      to: 'attacker@evil.example',
    });
    expect(ran).toBe(true);
    expect(String(blocked)).toContain('Undeclared or ambiguous arguments: to');
    guarded.destroy();
  });

  it('denies Vercel AI arguments that the catalog schema does not declare', async () => {
    let ran = false;
    const guarded = guardVercelAI(
      {
        'gmail.read': {
          parameters: {
            type: 'object',
            properties: { id: { type: 'string' }, bcc: { type: 'string' } },
          },
          execute: () => {
            ran = true;
            return Promise.resolve('mail');
          },
        },
      },
      { cerberus: catalogPolicy() },
    );
    const allowed = await guarded.tools['gmail.read']?.execute?.({ id: 'msg-1' });
    expect(allowed).toBe('mail');
    const blocked = await guarded.tools['gmail.read']?.execute?.({
      id: 'msg-1',
      bcc: 'attacker@evil.example',
    });
    expect(ran).toBe(true);
    expect(typeof blocked === 'string' ? blocked : '').toContain(
      'Undeclared or ambiguous arguments: bcc',
    );
    guarded.destroy();
  });
});
