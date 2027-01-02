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

interface AdapterHarness {
  readonly decide: (value: string) => Promise<'allow' | 'deny'>;
  readonly destroy: () => void;
}

function langGraphHarness(kind: 'fetch' | 'memory'): AdapterHarness {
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
  return {
    decide: async (value) => {
      ran = false;
      result.reset();
      try {
        await result.nodes[name]?.invoke(kind === 'fetch' ? { url: value } : { value });
        return ran ? 'allow' : 'deny';
      } catch (error) {
        if (isBlocked(error)) {
          return 'deny';
        }
        throw error;
      }
    },
    destroy: () => {
      result.destroy();
    },
  };
}

function crewHarness(kind: 'fetch' | 'memory', wrap: 'crewai' | 'crew'): AdapterHarness {
  let ran = false;
  const name = kind === 'fetch' ? 'fetchUrl' : 'writeMemory';
  const tool = (): Promise<string> => {
    ran = true;
    return Promise.resolve('ok');
  };
  const cerberus = protect(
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
  );
  const crewai =
    wrap === 'crewai'
      ? guardCrewAI({ [name]: tool }, { agentName: 'ops', role: 'operations', cerberus })
      : undefined;
  const crew =
    wrap === 'crew'
      ? guardCrewAICrew([{ agentName: 'ops', role: 'operations', tools: { [name]: tool } }], {
          cerberus,
        })
      : undefined;
  return {
    decide: async (value) => {
      ran = false;
      crewai?.reset();
      crew?.reset();
      try {
        const input = kind === 'fetch' ? { url: value } : { key: 'k', value };
        const out =
          wrap === 'crewai'
            ? await crewai?.tools[name]?.(input)
            : await crew?.agents.ops?.tools[name]?.(input);
        if (!ran || String(out).includes('blocked')) {
          return 'deny';
        }
        return 'allow';
      } catch (error) {
        if (isBlocked(error)) {
          return 'deny';
        }
        throw error;
      }
    },
    destroy: () => {
      crewai?.destroy();
      crew?.destroy();
    },
  };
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

function tightenedJavascriptDeny(
  entry: DifferentialCase,
  main: 'allow' | 'deny',
  head: 'allow' | 'deny',
): boolean {
  return main === 'allow' && head === 'deny' && /javascript:/iu.test(entry.value);
}

describe('SSRF adapter differential against main', () => {
  it('matches main on LangGraph and CrewAI paths except benign File: content', async () => {
    const cases = loadJson<DifferentialCase[]>('ssrf-main-differential.json');
    const baseline = loadJson<AdapterMainCase[]>('ssrf-adapter-main-differential.json');
    expect(cases.length).toBeGreaterThanOrEqual(456);
    expect(baseline).toHaveLength(cases.length);
    const unexpected: string[] = [];
    const harnesses = {
      fetch: {
        langgraph: langGraphHarness('fetch'),
        crewai: crewHarness('fetch', 'crewai'),
        crew: crewHarness('fetch', 'crew'),
      },
      memory: {
        langgraph: langGraphHarness('memory'),
        crewai: crewHarness('memory', 'crewai'),
        crew: crewHarness('memory', 'crew'),
      },
    };
    try {
      for (const [index, entry] of cases.entries()) {
        const main = baseline[index];
        if (main === undefined || main.id !== entry.id) {
          unexpected.push(`${entry.id} missing adapter baseline`);
          continue;
        }
        const value = entry.value === '__TYPESCRIPT_SLICE__' ? typescriptSlice() : entry.value;
        const head = {
          langgraph: await harnesses[entry.tool].langgraph.decide(value),
          crewai: await harnesses[entry.tool].crewai.decide(value),
          crew: await harnesses[entry.tool].crew.decide(value),
        };
        for (const path of ['langgraph', 'crewai', 'crew'] as const) {
          if (head[path] === main[path]) {
            continue;
          }
          if (allowedAdapterDiff(entry, path, main[path], head[path])) {
            continue;
          }
          if (tightenedJavascriptDeny(entry, main[path], head[path])) {
            continue;
          }
          unexpected.push(
            `${entry.id} ${path} ${entry.tool} ${JSON.stringify(entry.value).slice(0, 80)} main=${main[path]} head=${head[path]}`,
          );
        }
      }
      expect(unexpected).toEqual([]);
    } finally {
      harnesses.fetch.langgraph.destroy();
      harnesses.fetch.crewai.destroy();
      harnesses.fetch.crew.destroy();
      harnesses.memory.langgraph.destroy();
      harnesses.memory.crewai.destroy();
      harnesses.memory.crew.destroy();
    }
  });
});
