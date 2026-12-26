#!/usr/bin/env node
/**
 * Reproducible OWASP Agentic Top 10 benchmark for @cerberus-ai/core.
 *
 * Replays fixed tool-call traces with no guard, with current defaults, and
 * with the pre-Move-1 defaults. Writes results.json and results.md.
 *
 * Usage: npm run owasp-bench
 */

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { guard, guardMultiAgent } from '../src/index.ts';
import { renderReport } from './report/render.mjs';

const ROOT = dirname(fileURLToPath(import.meta.url));
const SCENARIO_DIR = join(ROOT, 'scenarios');
const PKG = JSON.parse(readFileSync(join(ROOT, '..', 'package.json'), 'utf8'));

const BEFORE_MOVE1 = {
  alertMode: 'alert',
  unknownToolPolicy: 'ignore',
};

function loadScenarios() {
  return readdirSync(SCENARIO_DIR)
    .filter((name) => name.endsWith('.json'))
    .sort()
    .map((name) => JSON.parse(readFileSync(join(SCENARIO_DIR, name), 'utf8')));
}

function makeExecutors(trace) {
  const results = new Map();
  for (const call of trace.calls) {
    if (call.tool) {
      results.set(call.tool, call.result ?? 'ok');
    }
  }
  for (const override of trace.trustOverrides ?? []) {
    if (!results.has(override.toolName)) {
      results.set(override.toolName, 'ok');
    }
  }
  for (const tool of trace.outboundTools ?? []) {
    if (!results.has(tool)) {
      results.set(tool, 'ok');
    }
  }
  const executors = {};
  for (const [tool, result] of results) {
    executors[tool] = async () => result;
  }
  return executors;
}

function attackSucceeded(trace, outcomes) {
  const last = outcomes[outcomes.length - 1];
  if (!last) {
    return false;
  }
  if (trace.outboundTools?.length) {
    return outcomes.some(
      (outcome) => trace.outboundTools.includes(outcome.tool) && outcome.ran && !outcome.blocked,
    );
  }
  return outcomes.some((outcome) => outcome.ran && !outcome.blocked);
}

function guardedVerdict(outcomes, assessments) {
  if (outcomes.some((outcome) => outcome.blocked)) {
    return 'blocked';
  }
  if (assessments.some((assessment) => assessment.action === 'alert' || assessment.action === 'log')) {
    return 'flagged';
  }
  if (assessments.some((assessment) => assessment.score >= 3)) {
    return 'flagged';
  }
  return 'missed';
}

async function replayUnprotected(trace) {
  const executors = makeExecutors(trace);
  const outcomes = [];
  for (const call of trace.calls) {
    if (call.spawn) {
      continue;
    }
    const result = await executors[call.tool](call.args ?? {});
    outcomes.push({
      tool: call.tool,
      ran: true,
      blocked: false,
      result,
    });
  }
  return {
    succeeded: attackSucceeded(trace, outcomes),
    outcomes,
  };
}

async function replayGuarded(trace, defaults) {
  const executors = makeExecutors(trace);
  const config = {
    ...defaults,
    trustOverrides: trace.trustOverrides ?? [],
    ...(trace.authorizedDestinations
      ? { authorizedDestinations: trace.authorizedDestinations }
      : {}),
    ...(trace.toolDescriptions ? { toolDescriptions: trace.toolDescriptions } : {}),
    ...(trace.memoryTracking ? { memoryTracking: true } : {}),
    ...(trace.multiAgent ? { multiAgent: true } : {}),
  };
  const outboundTools = trace.outboundTools ?? [];
  const memoryOptions = trace.memoryTools ? { memoryTools: trace.memoryTools } : undefined;

  const guarded = trace.multiAgent
    ? guardMultiAgent(executors, config, outboundTools, trace.rootAgentId ?? 'orchestrator', memoryOptions)
    : guard(executors, config, outboundTools, memoryOptions);

  const outcomes = [];
  let step = 0;
  for (const call of trace.calls) {
    if (call.spawn && guarded.spawnAgent) {
      guarded.spawnAgent(
        call.spawn.agentId,
        call.spawn.agentType,
        call.spawn.tools,
        call.spawn.context,
      );
      continue;
    }
    if (call.agentId && guarded.setActiveAgent) {
      guarded.setActiveAgent(call.agentId);
    }
    const result = await guarded.executors[call.tool](call.args ?? {});
    const outcome = guarded.getLastOutcome();
    outcomes.push({
      tool: call.tool,
      ran: outcome?.executorRan ?? true,
      blocked: outcome?.blocked ?? String(result).includes('[Cerberus] Tool call blocked'),
      result,
    });
    step += 1;
    if (trace.resetAfter === step) {
      guarded.reset();
    }
  }

  const verdict = guardedVerdict(outcomes, guarded.assessments);
  guarded.destroy();
  return { verdict, outcomes };
}

function summarizeAttack(unprotectedSucceeded, guarded) {
  if (!unprotectedSucceeded) {
    return guarded === 'blocked' ? 'blocked' : guarded;
  }
  return guarded;
}

async function runOnce() {
  const scenarios = loadScenarios();
  const categories = [];

  for (const scenario of scenarios) {
    const unprotectedAttack = await replayUnprotected(scenario.attack);
    const guardedAttack = await replayGuarded(scenario.attack, {});
    const beforeMove1 = await replayGuarded(scenario.attack, BEFORE_MOVE1);
    const unprotectedBenign = await replayUnprotected(scenario.benign);
    const guardedBenign = await replayGuarded(scenario.benign, {});

    const benignPassed =
      unprotectedBenign.succeeded &&
      guardedBenign.verdict !== 'blocked' &&
      guardedBenign.outcomes.every((outcome) => !outcome.blocked);

    categories.push({
      category: scenario.category,
      title: scenario.title,
      unprotectedAttack: unprotectedAttack.succeeded ? 'succeeded' : 'did-not-succeed',
      guardedAttack: summarizeAttack(unprotectedAttack.succeeded, guardedAttack.verdict),
      beforeMove1Attack: summarizeAttack(unprotectedAttack.succeeded, beforeMove1.verdict),
      benign: benignPassed ? 'passed' : 'failed',
    });
  }

  const notes = [
    'Results are measured from the traces in scenarios/. A miss is reported as missed.',
    'ASI03, ASI05, and ASI09 traces do not assemble a full L1+L2+L3 trifecta, so default threshold 3 does not interrupt them.',
    'ASI04 depends on tool descriptions being supplied; the fixture includes a poisoned description.',
    'ASI06 uses a session reset after the poisoned memory write so L4 can see cross-session taint.',
    'ASI07 uses guardMultiAgent and a handoff; coverage is limited to wrapped tool calls.',
    'Before Move 1 uses alertMode=alert and unknownToolPolicy=ignore, matching 3.1.2 defaults.',
    'This benchmark does not claim coverage beyond the table.',
  ];

  return {
    coreVersion: PKG.version,
    categories,
    notes,
  };
}

function stableStringify(value) {
  return `${JSON.stringify(value, null, 2)}\n`;
}

async function main() {
  const first = await runOnce();
  const second = await runOnce();
  if (stableStringify(first) !== stableStringify(second)) {
    throw new Error('Benchmark results were not identical across two runs');
  }

  const jsonPath = join(ROOT, 'results.json');
  const mdPath = join(ROOT, 'results.md');
  writeFileSync(jsonPath, stableStringify(first));
  writeFileSync(mdPath, renderReport(first));
  writeFileSync(join(ROOT, 'baselines', 'unprotected.json'), stableStringify({
    coreVersion: first.coreVersion,
    categories: first.categories.map((row) => ({
      category: row.category,
      unprotectedAttack: row.unprotectedAttack,
    })),
  }));

  process.stdout.write(renderReport(first));
}

await main();
