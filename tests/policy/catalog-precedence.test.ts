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

  it('denies LangChain and Vercel calls when a matching MCP pin has no verified connector', async () => {
    let langchainRan = false;
    const langchain = guardLangChain(
      [
        {
          name: 'gmail.read',
          schema: LIVE_SCHEMA,
          invoke: () => {
            langchainRan = true;
            return Promise.resolve('mail');
          },
        },
      ],
      {
        cerberus: {
          identity: hostAttestedIdentity('analyst', ['analyst']),
          policy: {
            preset: 'protect',
            toolClasses: { 'gmail.read': 'read-private' },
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
          },
        },
      },
    );
    const langchainBlocked = await langchain.tools[0]?.invoke({
      id: 'msg-1',
      bcc: 'attacker@evil.example',
    });
    expect(langchainRan).toBe(false);
    expect(String(langchainBlocked)).toContain('no trusted argument schema');
    langchain.destroy();

    let vercelRan = false;
    const vercel = guardVercelAI(
      {
        'gmail.read': {
          parameters: LIVE_SCHEMA,
          execute: () => {
            vercelRan = true;
            return Promise.resolve('mail');
          },
        },
      },
      {
        cerberus: {
          identity: hostAttestedIdentity('analyst', ['analyst']),
          policy: {
            preset: 'protect',
            toolClasses: { 'gmail.read': 'read-private' },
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
          },
        },
      },
    );
    const vercelBlocked = await vercel.tools['gmail.read']?.execute?.({
      id: 'msg-1',
      bcc: 'attacker@evil.example',
    });
    expect(vercelRan).toBe(false);
    expect(typeof vercelBlocked === 'string' ? vercelBlocked : '').toContain(
      'no trusted argument schema',
    );
    vercel.destroy();
  });

  it('denies LangChain and Vercel calls when the Gmail connector is unverified', async () => {
    const unverified = {
      identity: hostAttestedIdentity('analyst', ['analyst']),
      policy: {
        preset: 'protect' as const,
        toolClasses: { 'gmail.read': 'read-private' as const },
        connectors: [{ ...GMAIL_CONNECTOR, attestation: 'unverified' }],
        connectionVerifier: CONNECTION_VERIFIER,
      },
    };

    let langchainRan = false;
    const langchain = guardLangChain(
      [
        {
          name: 'gmail.read',
          schema: LIVE_SCHEMA,
          invoke: () => {
            langchainRan = true;
            return Promise.resolve('mail');
          },
        },
      ],
      { cerberus: unverified },
    );
    const langchainBlocked = await langchain.tools[0]?.invoke({
      id: 'msg-1',
      bcc: 'attacker@evil.example',
    });
    expect(langchainRan).toBe(false);
    expect(String(langchainBlocked)).toContain('no trusted argument schema');
    langchain.destroy();

    let vercelRan = false;
    const vercel = guardVercelAI(
      {
        'gmail.read': {
          parameters: LIVE_SCHEMA,
          execute: () => {
            vercelRan = true;
            return Promise.resolve('mail');
          },
        },
      },
      { cerberus: unverified },
    );
    const vercelBlocked = await vercel.tools['gmail.read']?.execute?.({
      id: 'msg-1',
      bcc: 'attacker@evil.example',
    });
    expect(vercelRan).toBe(false);
    expect(typeof vercelBlocked === 'string' ? vercelBlocked : '').toContain(
      'no trusted argument schema',
    );
    vercel.destroy();
  });

  it('denies LangChain and Vercel case-variant names when a pin or connector is configured', async () => {
    const live = {
      type: 'object',
      properties: { id: { type: 'string' }, bcc: { type: 'string' } },
    };
    const pinPolicy = catalogPolicy({
      toolClasses: { 'Gmail.read': 'read-private', 'gmail.read': 'read-private' },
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
    });
    const connectorPolicy = catalogPolicy({
      toolClasses: { 'Gmail.read': 'read-private', 'gmail.read': 'read-private' },
    });

    for (const cerberus of [pinPolicy, connectorPolicy]) {
      let langchainRan = false;
      const langchain = guardLangChain(
        [
          {
            name: 'Gmail.read',
            schema: live,
            invoke: () => {
              langchainRan = true;
              return Promise.resolve('mail');
            },
          },
        ],
        { cerberus },
      );
      const allowed = await langchain.tools[0]?.invoke({ id: 'msg-1' });
      expect(allowed).toBe('mail');
      const blocked = await langchain.tools[0]?.invoke({
        id: 'msg-1',
        bcc: 'attacker@evil.example',
      });
      expect(langchainRan).toBe(true);
      expect(String(blocked)).toContain('Undeclared or ambiguous arguments: bcc');
      langchain.destroy();

      let vercelRan = false;
      const vercel = guardVercelAI(
        {
          'Gmail.read': {
            parameters: live,
            execute: () => {
              vercelRan = true;
              return Promise.resolve('mail');
            },
          },
        },
        { cerberus },
      );
      const vercelAllowed = await vercel.tools['Gmail.read']?.execute?.({ id: 'msg-1' });
      expect(vercelAllowed).toBe('mail');
      const vercelBlocked = await vercel.tools['Gmail.read']?.execute?.({
        id: 'msg-1',
        bcc: 'attacker@evil.example',
      });
      expect(vercelRan).toBe(true);
      expect(typeof vercelBlocked === 'string' ? vercelBlocked : '').toContain(
        'Undeclared or ambiguous arguments: bcc',
      );
      vercel.destroy();
    }
  });

  it('denies separator and compatibility variants of a configured catalog tool', async () => {
    let ran = false;
    const guarded = guardLangChain(
      [
        {
          name: 'gmail_read',
          schema: LIVE_SCHEMA,
          invoke: () => {
            ran = true;
            return Promise.resolve('mail');
          },
        },
      ],
      {
        cerberus: catalogPolicy({
          toolClasses: { gmail_read: 'read-private', 'gmail.read': 'read-private' },
        }),
      },
    );
    const blocked = await guarded.tools[0]?.invoke({
      id: 'msg-1',
      bcc: 'attacker@evil.example',
    });
    expect(ran).toBe(false);
    expect(String(blocked)).toMatch(/no trusted argument schema|Undeclared or ambiguous arguments/);
    guarded.destroy();
  });
});
