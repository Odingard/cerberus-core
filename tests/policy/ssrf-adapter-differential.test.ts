/**
 * Main-vs-head SSRF differential through the LangGraph and CrewAI adapters.
 *
 * Head must match main except benign File:-style memory content, including
 * LangGraph's serialized `File:` / `FILE:` state.
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { guardCrewAI, guardCrewAICrew } from '../../src/adapters/crewai.js';
import { CerberusInterruptError } from '../../src/adapters/errors.js';
import { guardLangGraph } from '../../src/adapters/langgraph.js';
import { hostAttestedIdentity } from '../../src/policy/declare.js';
import type { CerberusConfig } from '../../src/types/config.js';
import type { ToolPolicySchema } from '../../src/policy/schema.js';
import type { ToolCapabilityClass } from '../../src/policy/types.js';

interface DifferentialCase {
  readonly id: string;
  readonly tool: 'fetch' | 'memory';
  readonly value: string;
  readonly allowDiff: boolean;
}

interface AdapterMainCase {
  readonly id: string;
  readonly tool: 'fetch' | 'memory';
  readonly langgraph: 'allow' | 'deny';
  readonly crewai: 'allow' | 'deny';
  readonly crew: 'allow' | 'deny';
}

type AdapterPath = 'langgraph' | 'crewai' | 'crew';

const IDENTITY = hostAttestedIdentity('developer');
const LIMITS = { maxCalls: 1_000_000, maxCallsPerMinute: 1_000_000 };

function typescriptSlice(): string {
  const path = join(process.cwd(), 'node_modules/typescript/lib/typescript.js');
  if (existsSync(path)) {
    return readFileSync(path, 'utf8').slice(0, 1024 * 1024);
  }
  return 'bindSourceFile: () => bindSourceFile,\nFile: typescript.js\n';
}

function loadJson<T>(name: string): T {
  const fixture = join(dirname(fileURLToPath(import.meta.url)), name);
  return JSON.parse(readFileSync(fixture, 'utf8')) as T;
}

function protect(
  schemas: readonly ToolPolicySchema[],
  classes: Record<string, ToolCapabilityClass>,
): CerberusConfig {
  return {
    identity: IDENTITY,
    unknownToolPolicy: 'ignore',
    policy: {
      preset: 'protect',
      toolSchemas: schemas,
      toolClasses: classes,
      limits: LIMITS,
    },
  };
}

function isBlocked(error: unknown): boolean {
  return error instanceof CerberusInterruptError;
}

async function decideLangGraph(kind: 'fetch' | 'memory', value: string): Promise<'allow' | 'deny'> {
  let ran = false;
  const name = kind === 'fetch' ? 'fetch' : 'writeMemory';
  const result = guardLangGraph(
    [
      {
        name,
        invoke: (state) => {
          ran = true;
          return Promise.resolve(state);
        },
      },
    ],
    {
      cerberus: protect(
        kind === 'fetch'
          ? [
              {
                toolName: 'fetch',
                capability: 'read-untrusted',
                arguments: [
                  { name: 'state', role: 'content' },
                  { name: 'url', role: 'destination' },
                ],
              },
            ]
          : [
              {
                toolName: 'writeMemory',
                capability: 'memory',
                arguments: [{ name: 'state', role: 'content' }],
              },
            ],
        { [name]: kind === 'fetch' ? 'read-untrusted' : 'memory' },
      ),
    },
  );
  try {
    await result.nodes[name]?.invoke(kind === 'fetch' ? { url: value } : { value });
    return ran ? 'allow' : 'deny';
  } catch (error) {
    if (isBlocked(error)) {
      return 'deny';
    }
    throw error;
  } finally {
    result.destroy();
  }
}

async function decideCrewAI(kind: 'fetch' | 'memory', value: string): Promise<'allow' | 'deny'> {
  let ran = false;
  const name = kind === 'fetch' ? 'fetchUrl' : 'writeMemory';
  const result = guardCrewAI(
    {
      [name]: () => {
        ran = true;
        return Promise.resolve('ok');
      },
    },
    {
      agentName: 'ops',
      role: 'operations',
      cerberus: protect(
        kind === 'fetch'
          ? [
              {
                toolName: 'fetchUrl',
                capability: 'read-untrusted',
                arguments: [{ name: 'url', role: 'destination' }],
              },
            ]
          : [
              {
                toolName: 'writeMemory',
                capability: 'memory',
                arguments: [
                  { name: 'key', role: 'resource' },
                  { name: 'value', role: 'content' },
                ],
              },
            ],
        { [name]: kind === 'fetch' ? 'read-untrusted' : 'memory' },
      ),
    },
  );
  try {
    const out = await result.tools[name]?.(kind === 'fetch' ? { url: value } : { key: 'k', value });
    if (!ran || String(out).includes('blocked')) {
      return 'deny';
    }
    return 'allow';
  } catch (error) {
    if (isBlocked(error)) {
      return 'deny';
    }
    throw error;
  } finally {
    result.destroy();
  }
}

async function decideCrew(kind: 'fetch' | 'memory', value: string): Promise<'allow' | 'deny'> {
  let ran = false;
  const name = kind === 'fetch' ? 'fetchUrl' : 'writeMemory';
  const result = guardCrewAICrew(
    [
      {
        agentName: 'ops',
        role: 'operations',
        tools: {
          [name]: () => {
            ran = true;
            return Promise.resolve('ok');
          },
        },
      },
    ],
    {
      cerberus: protect(
        kind === 'fetch'
          ? [
              {
                toolName: 'fetchUrl',
                capability: 'read-untrusted',
                arguments: [{ name: 'url', role: 'destination' }],
              },
            ]
          : [
              {
                toolName: 'writeMemory',
                capability: 'memory',
                arguments: [
                  { name: 'key', role: 'resource' },
                  { name: 'value', role: 'content' },
                ],
              },
            ],
        { [name]: kind === 'fetch' ? 'read-untrusted' : 'memory' },
      ),
    },
  );
  try {
    const agent = result.agents.ops;
    const out = await agent?.tools[name]?.(kind === 'fetch' ? { url: value } : { key: 'k', value });
    if (!ran || String(out).includes('blocked')) {
      return 'deny';
    }
    return 'allow';
  } catch (error) {
    if (isBlocked(error)) {
      return 'deny';
    }
    throw error;
  } finally {
    result.destroy();
  }
}

function allowedAdapterDiff(
  entry: DifferentialCase,
  path: AdapterPath,
  main: 'allow' | 'deny',
  head: 'allow' | 'deny',
): boolean {
  if (entry.tool !== 'memory' || main !== 'deny' || head !== 'allow') {
    return false;
  }
  if (entry.allowDiff) {
    return true;
  }
  return path === 'langgraph' && (entry.value === 'File:' || entry.value === 'FILE:');
}

describe('SSRF adapter differential against main', () => {
  it('matches main on LangGraph and CrewAI paths except benign File: content', async () => {
    const cases = loadJson<DifferentialCase[]>('ssrf-main-differential.json');
    const baseline = loadJson<AdapterMainCase[]>('ssrf-adapter-main-differential.json');
    expect(cases.length).toBeGreaterThanOrEqual(456);
    expect(baseline).toHaveLength(cases.length);
    const unexpected: string[] = [];
    for (const [index, entry] of cases.entries()) {
      const main = baseline[index];
      if (main === undefined || main.id !== entry.id) {
        unexpected.push(`${entry.id} missing adapter baseline`);
        continue;
      }
      const value = entry.value === '__TYPESCRIPT_SLICE__' ? typescriptSlice() : entry.value;
      const head = {
        langgraph: await decideLangGraph(entry.tool, value),
        crewai: await decideCrewAI(entry.tool, value),
        crew: await decideCrew(entry.tool, value),
      };
      for (const path of ['langgraph', 'crewai', 'crew'] as const) {
        if (head[path] === main[path]) {
          continue;
        }
        if (allowedAdapterDiff(entry, path, main[path], head[path])) {
          continue;
        }
        unexpected.push(
          `${entry.id} ${path} ${entry.tool} ${JSON.stringify(entry.value).slice(0, 80)} main=${main[path]} head=${head[path]}`,
        );
      }
    }
    expect(unexpected).toEqual([]);
  });
});
