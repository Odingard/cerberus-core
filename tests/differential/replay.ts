import { guard } from '../../src/middleware/wrap.js';
import { hostAttestedIdentity } from '../../src/policy/declare.js';
import { createMemoryLimitStore } from '../../src/policy/limits.js';
import type { ToolPolicySchema } from '../../src/policy/schema.js';
import type { DecisionCase } from './decision-corpus.js';

const SCHEMAS: ToolPolicySchema[] = [
  {
    toolName: 'readDatabase',
    capability: 'read-private',
    confidentiality: 'private',
    contentTrust: 'trusted',
    arguments: [{ name: 'q', role: 'content' }],
    customerVisibleFields: ['email', 'name', 'phone'],
  },
  {
    toolName: 'fetchUrl',
    capability: 'read-untrusted',
    confidentiality: 'public',
    contentTrust: 'untrusted',
    arguments: [{ name: 'url', role: 'destination' }],
  },
  {
    toolName: 'sendEmail',
    capability: 'outbound',
    arguments: [
      { name: 'to', role: 'destination' },
      { name: 'body', role: 'content' },
    ],
  },
];

export interface CallDecision {
  readonly tool: string;
  readonly ran: boolean;
  readonly blocked: boolean;
  readonly held: boolean;
  readonly effect: string | undefined;
  readonly action: string | undefined;
  readonly score: number | undefined;
  readonly signals: readonly string[];
}

export interface CaseDecision {
  readonly id: string;
  readonly kind: DecisionCase['kind'];
  readonly calls: readonly CallDecision[];
}

export async function replayCase(scenario: DecisionCase): Promise<CaseDecision> {
  const results = new Map(
    scenario.calls.map((call, index) => [`${call.tool}:${String(index)}`, call.result]),
  );
  const counters = new Map<string, number>();
  const executors = {
    readDatabase: (): Promise<string> => Promise.resolve(nextResult('readDatabase')),
    fetchUrl: (): Promise<string> => Promise.resolve(nextResult('fetchUrl')),
    sendEmail: (): Promise<string> => Promise.resolve(nextResult('sendEmail')),
  };

  function nextResult(tool: string): string {
    const index = counters.get(tool) ?? 0;
    counters.set(tool, index + 1);
    const match = scenario.calls.filter((call) => call.tool === tool)[index];
    return match?.result ?? results.get(`${tool}:0`) ?? '';
  }

  const guarded = guard(
    executors,
    {
      alertMode: 'interrupt',
      identity: hostAttestedIdentity('analyst', ['analyst']),
      authorizedDestinations: [...(scenario.authorizedDestinations ?? [])],
      trustOverrides: [
        { toolName: 'readDatabase', trustLevel: 'trusted', confidentiality: 'private' },
        { toolName: 'fetchUrl', trustLevel: 'untrusted', contentTrust: 'untrusted' },
      ],
      policy: {
        toolSchemas: SCHEMAS,
        limitStore: createMemoryLimitStore(),
        limits: { maxCalls: 10_000, maxCallsPerMinute: 10_000 },
      },
    },
    ['sendEmail'],
  );

  const calls: CallDecision[] = [];
  for (const call of scenario.calls) {
    const executor = guarded.executors[call.tool];
    if (executor === undefined) {
      throw new Error(`Unknown tool ${call.tool}`);
    }
    await executor(call.args);
    const outcome = guarded.getLastOutcome();
    const assessment = guarded.assessments[guarded.assessments.length - 1];
    calls.push({
      tool: call.tool,
      ran: outcome?.executorRan ?? false,
      blocked: outcome?.blocked ?? false,
      held: outcome?.held === true,
      effect: outcome?.policyEffect,
      action: assessment?.action,
      score: assessment?.score,
      signals: assessment?.signals.map((signal) => signal.signal) ?? [],
    });
  }
  guarded.destroy();
  return { id: scenario.id, kind: scenario.kind, calls };
}

export async function replayCorpus(
  corpus: readonly DecisionCase[],
): Promise<readonly CaseDecision[]> {
  const out: CaseDecision[] = [];
  for (const scenario of corpus) {
    out.push(await replayCase(scenario));
  }
  return out;
}
