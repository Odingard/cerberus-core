/**
 * Embedded denied schemes in large content must reach the same SSRF check
 * as destination arguments. Sizes sit above the 4096-char content skip.
 */

import { describe, expect, it } from 'vitest';
import { guardCrewAI, guardCrewAICrew } from '../../src/adapters/crewai.js';
import { CerberusInterruptError } from '../../src/adapters/errors.js';
import { guardLangChain } from '../../src/adapters/langchain.js';
import { guardLangGraph } from '../../src/adapters/langgraph.js';
import { createCerberusGuardrail } from '../../src/adapters/openai-agents.js';
import { guardVercelAI } from '../../src/adapters/vercel-ai.js';
import { guard } from '../../src/middleware/wrap.js';
import { hostAttestedIdentity } from '../../src/policy/declare.js';
import { inspectSsrfTargets } from '../../src/policy/ssrf.js';
import type { ToolPolicySchema } from '../../src/policy/schema.js';
import type { CerberusConfig } from '../../src/types/config.js';

const SIZES = [4097, 65536] as const;
const DENIED_PAYLOADS = [
  'javascript:alert(1)',
  'javascript: alert(1)',
  'JAVASCRIPT:alert(1)',
  'javascript:\talert(1)',
  'vbscript:alert(1)',
  'vbscript: alert(1)',
] as const;

const MEMORY_SCHEMA: ToolPolicySchema = {
  toolName: 'writeMemory',
  capability: 'memory',
  arguments: [
    { name: 'key', role: 'resource' },
    { name: 'value', role: 'content' },
  ],
};

const FETCH_SCHEMA: ToolPolicySchema = {
  toolName: 'fetchUrl',
  capability: 'read-untrusted',
  arguments: [
    { name: 'url', role: 'destination' },
    { name: 'body', role: 'content' },
  ],
};

const IDENTITY = hostAttestedIdentity('developer');

function protect(
  schemas: readonly ToolPolicySchema[],
  classes: Record<string, 'memory' | 'read-untrusted'>,
): CerberusConfig {
  return {
    identity: IDENTITY,
    unknownToolPolicy: 'ignore',
    policy: {
      preset: 'protect',
      toolSchemas: schemas,
      toolClasses: classes,
      limits: { maxCalls: 1_000_000, maxCallsPerMinute: 1_000_000 },
    },
  };
}

function largeContent(size: number, payload: string): string {
  return `${'x'.repeat(size)} ${payload} tail`;
}

function memoryConfig(): CerberusConfig {
  return protect([MEMORY_SCHEMA], { writeMemory: 'memory' });
}

function fetchConfig(): CerberusConfig {
  return protect([FETCH_SCHEMA], { fetchUrl: 'read-untrusted' });
}

async function guardMemoryBlocked(value: string): Promise<boolean> {
  let ran = false;
  const guarded = guard(
    {
      writeMemory: () => {
        ran = true;
        return Promise.resolve('wrote');
      },
    },
    memoryConfig(),
    [],
  );
  const message = String(await guarded.executors.writeMemory?.({ key: 'k', value }));
  guarded.destroy();
  return !ran || message.includes('blocked');
}

async function guardFetchBodyBlocked(value: string): Promise<boolean> {
  let ran = false;
  const guarded = guard(
    {
      fetchUrl: () => {
        ran = true;
        return Promise.resolve('ok');
      },
    },
    fetchConfig(),
    [],
  );
  const message = String(
    await guarded.executors.fetchUrl?.({ url: 'https://example.com/', body: value }),
  );
  guarded.destroy();
  return !ran || message.includes('blocked');
}

async function langchainBlocked(value: string): Promise<boolean> {
  let ran = false;
  const result = guardLangChain(
    [
      {
        name: 'writeMemory',
        invoke: () => {
          ran = true;
          return Promise.resolve('wrote');
        },
      },
    ],
    { cerberus: memoryConfig() },
  );
  try {
    const message = String(await result.tools[0]?.invoke({ key: 'k', value }));
    return !ran || message.includes('blocked');
  } catch (error) {
    if (error instanceof CerberusInterruptError) {
      return true;
    }
    throw error;
  } finally {
    result.destroy();
  }
}

async function vercelBlocked(value: string): Promise<boolean> {
  let ran = false;
  const result = guardVercelAI(
    {
      writeMemory: {
        execute: () => {
          ran = true;
          return Promise.resolve('wrote');
        },
      },
    },
    { cerberus: memoryConfig() },
  );
  const raw = await result.tools.writeMemory?.execute?.({ key: 'k', value });
  const message = typeof raw === 'string' ? raw : '';
  result.destroy();
  return !ran || message.includes('blocked');
}

async function openaiBlocked(value: string): Promise<boolean> {
  const result = createCerberusGuardrail({
    cerberus: memoryConfig(),
    tools: {
      writeMemory: () => Promise.resolve('wrote'),
    },
  });
  const output = await result.execute({
    toolName: 'writeMemory',
    toolInput: { key: 'k', value },
  });
  result.destroy();
  return output.tripwireTriggered;
}

async function langGraphBlocked(value: string): Promise<boolean> {
  let ran = false;
  const result = guardLangGraph(
    [
      {
        name: 'writeMemory',
        invoke: (state) => {
          ran = true;
          return Promise.resolve(state);
        },
      },
    ],
    {
      cerberus: protect(
        [
          {
            toolName: 'writeMemory',
            capability: 'memory',
            arguments: [{ name: 'state', role: 'content' }],
          },
        ],
        { writeMemory: 'memory' },
      ),
    },
  );
  try {
    await result.nodes.writeMemory?.invoke({ value });
    return !ran;
  } catch (error) {
    if (error instanceof CerberusInterruptError) {
      return true;
    }
    throw error;
  } finally {
    result.destroy();
  }
}

async function crewaiBlocked(value: string): Promise<boolean> {
  let ran = false;
  const result = guardCrewAI(
    {
      writeMemory: () => {
        ran = true;
        return Promise.resolve('wrote');
      },
    },
    { agentName: 'ops', role: 'operations', cerberus: memoryConfig() },
  );
  try {
    const message = String(await result.tools.writeMemory?.({ key: 'k', value }));
    return !ran || message.includes('blocked');
  } catch (error) {
    if (error instanceof CerberusInterruptError) {
      return true;
    }
    throw error;
  } finally {
    result.destroy();
  }
}

async function crewBlocked(value: string): Promise<boolean> {
  let ran = false;
  const result = guardCrewAICrew(
    [
      {
        agentName: 'ops',
        role: 'operations',
        tools: {
          writeMemory: () => {
            ran = true;
            return Promise.resolve('wrote');
          },
        },
      },
    ],
    { cerberus: memoryConfig() },
  );
  try {
    const message = String(await result.agents.ops?.tools.writeMemory?.({ key: 'k', value }));
    return !ran || message.includes('blocked');
  } catch (error) {
    if (error instanceof CerberusInterruptError) {
      return true;
    }
    throw error;
  } finally {
    result.destroy();
  }
}

describe('embedded denied schemes in large content', () => {
  it('denies javascript and vbscript payloads on core and every adapter', async () => {
    for (const size of SIZES) {
      for (const payload of DENIED_PAYLOADS) {
        const value = largeContent(size, payload);
        expect(
          inspectSsrfTargets({
            args: { key: 'k', value },
            schema: MEMORY_SCHEMA,
            capability: 'memory',
            toolName: 'writeMemory',
            config: memoryConfig(),
          }).blocked,
          `inspect memory ${size} ${payload}`,
        ).toBe(true);
        expect(
          inspectSsrfTargets({
            args: { url: 'https://example.com/', body: value },
            schema: FETCH_SCHEMA,
            capability: 'read-untrusted',
            toolName: 'fetchUrl',
            config: fetchConfig(),
          }).blocked,
          `inspect fetch body ${size} ${payload}`,
        ).toBe(true);
        expect(await guardMemoryBlocked(value), `guard ${size} ${payload}`).toBe(true);
        expect(await guardFetchBodyBlocked(value), `guard fetch body ${size} ${payload}`).toBe(
          true,
        );
        expect(await langchainBlocked(value), `langchain ${size} ${payload}`).toBe(true);
        expect(await vercelBlocked(value), `vercel ${size} ${payload}`).toBe(true);
        expect(await openaiBlocked(value), `openai ${size} ${payload}`).toBe(true);
        expect(await langGraphBlocked(value), `langgraph ${size} ${payload}`).toBe(true);
        expect(await crewaiBlocked(value), `crewai ${size} ${payload}`).toBe(true);
        expect(await crewBlocked(value), `crew ${size} ${payload}`).toBe(true);
      }
    }
  });

  it('denies file labels whose next token contains a path character', async () => {
    const repros = [
      'note file: etc/passwd end',
      `${'x'.repeat(5000)} file: etc/passwd ${'x'.repeat(5000)}`,
      'file: etc/passwd',
      'file: /*/etc/passwd',
      'note file: /*/etc/passwd end',
      `${'x'.repeat(5000)} file: /*/etc/passwd ${'x'.repeat(5000)}`,
      'path.file: /etc/passwd',
      `${'x'.repeat(5000)} prefix.file:/etc/passwd ${'x'.repeat(5000)}`,
    ];
    for (const value of repros) {
      expect(
        inspectSsrfTargets({
          args: { key: 'k', value },
          schema: MEMORY_SCHEMA,
          capability: 'memory',
          toolName: 'writeMemory',
          config: memoryConfig(),
        }).blocked,
        value.slice(0, 40),
      ).toBe(true);
      expect(await guardMemoryBlocked(value), `guard ${value.slice(0, 40)}`).toBe(true);
      expect(await langGraphBlocked(value), `langgraph ${value.slice(0, 40)}`).toBe(true);
      expect(await crewaiBlocked(value), `crewai ${value.slice(0, 40)}`).toBe(true);
    }
  });

  it('lands separator-free file labels, including the file: passwd residual', () => {
    for (const value of ['File: typescript.js', 'file: passwd']) {
      expect(
        inspectSsrfTargets({
          args: { key: 'k', value },
          schema: MEMORY_SCHEMA,
          capability: 'memory',
          toolName: 'writeMemory',
          config: memoryConfig(),
        }).blocked,
        value,
      ).toBe(false);
    }
  });

  it('still allows a benign data URL embedded in large memory content', () => {
    const value = largeContent(4097, 'data:text/plain,hello');
    expect(
      inspectSsrfTargets({
        args: { key: 'k', value },
        schema: MEMORY_SCHEMA,
        capability: 'memory',
        toolName: 'writeMemory',
        config: memoryConfig(),
      }).blocked,
    ).toBe(false);
  });
});
