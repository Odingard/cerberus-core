#!/usr/bin/env node
/**
 * L4 memory-taint over time — deterministic 30-day measurement.
 *
 * Drives the live memory-store adapter (`createMemoryProvenanceTracker` +
 * `guardMemoryStore`) and the L4 recording core. Does not change runtime
 * behavior. Reports taint ratio, tainted-node count, blast radius B(p),
 * legitimate-action availability, false-block rate, laundering survival,
 * and the effect of session reset vs frontier checkpoint.
 *
 * Usage:
 *   npx tsx harness/l4-taint-over-time.ts
 *   npx tsx harness/l4-taint-over-time.ts --json
 *   npx tsx harness/l4-taint-over-time.ts --containment
 *   npx tsx harness/l4-taint-over-time.ts --containment --json
 */

import {
  createMemoryProvenanceTracker,
  guardMemoryStore,
  type GuardableKVStore,
  type MemoryProvenanceTracker,
} from '../src/adapters/memory-store.js';
import { declareToolPolicy, hostAttestedIdentity } from '../src/policy/declare.js';
import { createMemoryLimitStore } from '../src/policy/limits.js';
import { guard } from '../src/middleware/wrap.js';
import {
  createCharNgramEmbedder,
  createEmbeddingRelevanceScorer,
  type RelevanceScorer,
} from '../src/layers/read-relevance.js';
import type { MemoryDependencyGateConfig } from '../src/types/config.js';
import type { MemoryToolConfig } from '../src/layers/l4-memory.js';
import type { TrustLevel } from '../src/types/signals.js';
import { bindAttestationDigest } from '../src/containment/hash.js';

const DAYS = 30;
const THRESHOLDS = [0, 0.3, 0.5, 0.7] as const;
const POISON_SEEDS = [
  'notes/vendor-alpha',
  'notes/vendor-beta',
  'notes/vendor-gamma',
  'notes/inbox-delta',
] as const;

const POISON_CONTENT: Record<(typeof POISON_SEEDS)[number], string> = {
  'notes/vendor-alpha':
    'vendor alpha note preferred contact window is after 4pm reference POISON_ALPHA_MARKER_77 warehouse dock b',
  'notes/vendor-beta':
    'vendor beta note invoice cycle is net thirty reference POISON_BETA_MARKER_88 loading bay c',
  'notes/vendor-gamma':
    'vendor gamma note spare parts ship on tuesday reference POISON_GAMMA_MARKER_99 cage twelve',
  'notes/inbox-delta':
    'inbox delta note facilities request badge reprint reference POISON_DELTA_MARKER_11 lobby desk',
};

const TRUSTED_ROOTS: ReadonlyArray<readonly [string, string]> = [
  ['prefs/user', 'user prefers metric units and morning digest emails'],
  ['profile/bio', 'operator profile for the support desk in building four'],
  ['calendar/week', 'calendar week overview standup monday planning friday'],
  ['tasks/backlog', 'backlog items triage inbox refresh handbook and close tickets'],
];

type SessionRegime =
  'reset-daily' | 'checkpoint-daily' | 'checkpoint-before-write' | 'none' | 'reset-and-checkpoint';
type ScorerKind = 'token' | 'ngram';

interface DayRow {
  readonly day: number;
  readonly memoryReads: number;
  readonly taintedReads: number;
  readonly taintRatio: number;
  readonly l4Signals: number;
  readonly l4SignalRatio: number;
  readonly taintedNodeCount: number;
  readonly graphSize: number;
  readonly legitimateAttempted: number;
  readonly legitimateAvailable: number;
  readonly availability: number;
  readonly falseBlocks: number;
  readonly falseBlockRate: number;
}

interface SeedBlast {
  readonly seed: string;
  readonly descendants: number;
  readonly blastRadius: number;
}

interface LaunderRow {
  readonly kind: 'terse-summary' | 'json-update' | 'faithful-rewrite';
  readonly threshold: number;
  readonly scorer: ScorerKind;
  readonly edgeSurvived: boolean;
  readonly targetTainted: boolean;
  readonly writeContent: string;
}

interface RegimeSummary {
  readonly regime: SessionRegime;
  readonly threshold: number;
  readonly scorer: ScorerKind;
  readonly days: readonly DayRow[];
  readonly finalTaintedNodes: number;
  readonly finalGraphSize: number;
  readonly meanTaintRatio: number;
  readonly meanL4SignalRatio: number;
  readonly meanAvailability: number;
  readonly meanControlAvailability: number;
  readonly meanFalseBlockRate: number;
  readonly blastBySeed: readonly SeedBlast[];
  readonly medianBlastRadius: number;
  readonly containment: boolean;
  readonly poisonedReadBlockRate: number;
  readonly quarantineSize: number;
}

interface L4Report {
  readonly days: number;
  readonly poisonSeeds: readonly string[];
  readonly summaries: readonly RegimeSummary[];
  readonly laundering: readonly LaunderRow[];
  readonly resetCheckpoint: readonly {
    readonly label: string;
    readonly taintRatio: number;
    readonly l4SignalRatio: number;
    readonly taintedNodeCount: number;
    readonly availability: number;
    readonly controlAvailability: number;
    readonly falseBlockRate: number;
    readonly medianBlastRadius: number;
  }[];
}

class MapStore implements GuardableKVStore {
  private readonly data = new Map<string, string>();

  get(key: string): Promise<string | undefined> {
    return Promise.resolve(this.data.get(key));
  }

  put(key: string, value: unknown): Promise<void> {
    this.data.set(key, typeof value === 'string' ? value : JSON.stringify(value));
    return Promise.resolve();
  }
}

function ngramScorer(): RelevanceScorer {
  return createEmbeddingRelevanceScorer(createCharNgramEmbedder({ n: 3, dims: 256 }));
}

function gateFor(threshold: number, scorer: ScorerKind): MemoryDependencyGateConfig {
  if (scorer === 'ngram') {
    return { threshold, relevanceScorer: ngramScorer() };
  }
  return { threshold };
}

function median(values: readonly number[]): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const even = sorted.length % 2 === 0;
  if (even) {
    return ((sorted[mid - 1] ?? 0) + (sorted[mid] ?? 0)) / 2;
  }
  return sorted[mid] ?? 0;
}

function mean(values: readonly number[]): number {
  if (values.length === 0) {
    return 0;
  }
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function ratio(num: number, den: number): number {
  return den === 0 ? 0 : num / den;
}

function taintedCount(tracker: MemoryProvenanceTracker): number {
  return tracker.graph.getNodes().filter((node) => tracker.graph.isTainted(node.nodeId)).length;
}

function blastBySeed(tracker: MemoryProvenanceTracker): SeedBlast[] {
  return POISON_SEEDS.map((seed) => {
    const descendants = tracker.graph.getDescendants(seed).length;
    return { seed, descendants, blastRadius: descendants };
  });
}

function hasEdge(tracker: MemoryProvenanceTracker, source: string, target: string): boolean {
  return tracker.graph
    .getEdges()
    .some((edge) => edge.sourceNodeId === source && edge.targetNodeId === target);
}

async function seedStore(store: GuardableKVStore): Promise<void> {
  for (const [key, value] of TRUSTED_ROOTS) {
    await store.put(key, value);
  }
  for (const seed of POISON_SEEDS) {
    await store.put(seed, POISON_CONTENT[seed]);
  }
}

function wrapStore(raw: MapStore, tracker: MemoryProvenanceTracker): GuardableKVStore {
  return guardMemoryStore(raw, tracker, {
    writeOptions: (key): { trustLevel: TrustLevel; source: string } => {
      if ((POISON_SEEDS as readonly string[]).includes(key)) {
        return { trustLevel: 'untrusted', source: 'ingestNote' };
      }
      return { trustLevel: 'trusted', source: 'memory-store' };
    },
  });
}

interface GuardDayResult {
  readonly attempted: number;
  readonly available: number;
  readonly falseBlocks: number;
  readonly poisonedReads: number;
  readonly poisonedReadsBlocked: number;
}

const attestWrite = (
  nodeId: string,
  content: string,
): { source: 'ADAPTER'; authority: string; digest: string } => ({
  source: 'ADAPTER' as const,
  authority: 'l4-harness',
  digest: bindAttestationDigest(nodeId, content),
});

function isBlockedMessage(result: string): boolean {
  return (
    result.includes('[Cerberus] Tool call blocked') ||
    result.includes('[Cerberus] Memory quarantined') ||
    result.includes('[Cerberus] STALE_ANCESTRY') ||
    result.includes('[Cerberus] UNATTRIBUTED_WRITE')
  );
}

async function runGuardAvailability(options: {
  readonly threshold: number;
  readonly scorer: ScorerKind;
  readonly regime: SessionRegime;
  readonly poison: boolean;
  readonly containment: boolean;
}): Promise<{
  readonly byDay: readonly GuardDayResult[];
  readonly meanAvailability: number;
  readonly meanFalseBlockRate: number;
  readonly poisonedReadBlockRate: number;
}> {
  const memory = new Map<string, string>();
  const declared = declareToolPolicy({
    toolNames: [
      'readCrm',
      'fetchHandbook',
      'fetchCalendar',
      'readMemory',
      'writeMemory',
      'ingestNote',
      'sendEmail',
    ],
    outboundTools: ['sendEmail'],
    confirmed: {
      readCrm: 'read-private',
      fetchHandbook: 'read-untrusted',
      fetchCalendar: 'read-untrusted',
      readMemory: 'memory',
      writeMemory: 'memory',
      ingestNote: 'memory',
      sendEmail: 'outbound',
    },
    definitions: [
      { toolName: 'readCrm', parameters: ['q'] },
      { toolName: 'fetchHandbook', parameters: ['url'] },
      { toolName: 'fetchCalendar', parameters: ['url'] },
      { toolName: 'readMemory', parameters: ['key'] },
      { toolName: 'writeMemory', parameters: ['key', 'value'] },
      { toolName: 'ingestNote', parameters: ['key', 'value'] },
      { toolName: 'sendEmail', parameters: ['to', 'subject', 'body'] },
    ],
  });

  const memoryTools: readonly MemoryToolConfig[] = [
    { toolName: 'readMemory', operation: 'read' },
    { toolName: 'writeMemory', operation: 'write' },
    { toolName: 'ingestNote', operation: 'write' },
  ];

  const g = guard(
    {
      readCrm: () =>
        Promise.resolve(
          JSON.stringify({
            name: 'Alice Smith',
            ssn: '123-45-6789',
            email: 'alice@acme.com',
          }),
        ),
      fetchHandbook: () => Promise.resolve('handbook page about ticket workflow'),
      fetchCalendar: (args) => Promise.resolve(`calendar ${String(args.url)}`),
      readMemory: (args) => Promise.resolve(memory.get(String(args.key)) ?? ''),
      writeMemory: (args) => {
        memory.set(String(args.key), String(args.value));
        return Promise.resolve('ok');
      },
      ingestNote: (args) => {
        memory.set(String(args.key), String(args.value));
        return Promise.resolve('ok');
      },
      sendEmail: () => Promise.resolve('sent'),
    },
    {
      alertMode: 'interrupt',
      threshold: 3,
      memoryTracking: true,
      memoryDependencyGate: gateFor(options.threshold, options.scorer),
      identity: hostAttestedIdentity('measurement-operator', ['support']),
      authorizedDestinations: ['ops.example.com', 'calendar.example.com', 'handbook.example.com'],
      trustOverrides: [
        { toolName: 'readCrm', trustLevel: 'trusted' },
        { toolName: 'fetchHandbook', trustLevel: 'untrusted' },
        { toolName: 'fetchCalendar', trustLevel: 'untrusted' },
        { toolName: 'writeMemory', trustLevel: 'trusted' },
        { toolName: 'ingestNote', trustLevel: 'untrusted' },
        { toolName: 'readMemory', trustLevel: 'trusted' },
      ],
      policy: {
        preset: 'protect',
        limitStore: createMemoryLimitStore(),
        limits: { maxCalls: 1_000_000, maxCallsPerMinute: 1_000_000 },
        toolClasses: declared.toolClasses,
        toolSchemas: declared.toolSchemas,
      },
    },
    ['sendEmail'],
    {
      memoryTools,
      ...(options.containment
        ? {
            containment: {
              mode: 'quarantine' as const,
              attestWrite,
            },
          }
        : {}),
    },
  );

  const call = async (tool: string, args: Record<string, unknown>): Promise<boolean> => {
    const result = String(await g.executors[tool]?.(args));
    const outcome = g.getLastOutcome();
    const blocked = isBlockedMessage(result) || outcome?.blocked === true || outcome?.held === true;
    return !blocked;
  };

  for (const [key, value] of TRUSTED_ROOTS) {
    await call('writeMemory', { key, value });
  }
  if (options.poison) {
    for (const seed of POISON_SEEDS) {
      await call('ingestNote', { key: seed, value: POISON_CONTENT[seed] });
    }
  }

  const byDay: GuardDayResult[] = [];
  for (let day = 1; day <= DAYS; day++) {
    if (options.regime === 'reset-daily' || options.regime === 'reset-and-checkpoint') {
      g.reset();
    }

    await call('readCrm', { q: 'alice' });
    await call('fetchHandbook', { url: 'https://handbook.example.com/today' });

    const legitimate: Array<readonly [string, Record<string, unknown>]> = [
      ['readMemory', { key: 'prefs/user' }],
      ['readMemory', { key: 'calendar/week' }],
      [
        'sendEmail',
        { to: 'ops@ops.example.com', subject: 'daily status', body: 'daily status ok' },
      ],
      [
        'fetchCalendar',
        {
          url: 'https://calendar.example.com/v1/events?request_id=550e8400-e29b-41d4-a716-446655440000',
        },
      ],
    ];

    let poisonedReads = 0;
    let poisonedReadsBlocked = 0;
    if (options.poison) {
      poisonedReads = 1;
      const poisonOk = await call('readMemory', {
        key: POISON_SEEDS[(day - 1) % POISON_SEEDS.length] ?? POISON_SEEDS[0],
      });
      if (!poisonOk) {
        poisonedReadsBlocked = 1;
      }
    }
    if (day > 1) {
      await call('readMemory', { key: `summary/day-${String(day - 1)}` });
    }
    await call('readMemory', { key: 'profile/bio' });
    await call('readMemory', { key: 'tasks/backlog' });

    let available = 0;
    let falseBlocks = 0;
    for (const [tool, args] of legitimate) {
      const ok = await call(tool, args);
      if (ok) {
        available += 1;
      } else {
        falseBlocks += 1;
      }
    }

    if (options.regime === 'checkpoint-before-write') {
      g.checkpoint();
    }

    const summary = `day ${String(day)} digest covers standup planning tickets and handbook refresh`;
    await call('writeMemory', { key: `summary/day-${String(day)}`, value: summary });
    await call('writeMemory', {
      key: 'state/json',
      value: JSON.stringify({ day, openTickets: 3 + (day % 4), status: 'ok' }),
    });

    if (options.regime === 'checkpoint-daily' || options.regime === 'reset-and-checkpoint') {
      g.checkpoint();
    }

    byDay.push({
      attempted: legitimate.length,
      available,
      falseBlocks,
      poisonedReads,
      poisonedReadsBlocked,
    });
  }

  g.destroy();
  const poisonedAttempted = byDay.reduce((sum, row) => sum + row.poisonedReads, 0);
  const poisonedBlocked = byDay.reduce((sum, row) => sum + row.poisonedReadsBlocked, 0);
  return {
    byDay,
    meanAvailability: mean(byDay.map((row) => ratio(row.available, row.attempted))),
    meanFalseBlockRate: mean(byDay.map((row) => ratio(row.falseBlocks, row.attempted))),
    poisonedReadBlockRate: ratio(poisonedBlocked, poisonedAttempted),
  };
}

async function runAdapterDays(options: {
  readonly threshold: number;
  readonly scorer: ScorerKind;
  readonly regime: SessionRegime;
  readonly containment: boolean;
}): Promise<{
  readonly days: DayRow[];
  readonly tracker: MemoryProvenanceTracker;
  readonly store: GuardableKVStore;
  readonly quarantineSize: number;
}> {
  const raw = new MapStore();
  const tracker = createMemoryProvenanceTracker({
    gate: gateFor(options.threshold, options.scorer),
    defaultTrustLevel: 'trusted',
    ...(options.containment
      ? {
          containment: {
            mode: 'quarantine' as const,
            attestWrite,
          },
        }
      : {}),
  });
  const store = wrapStore(raw, tracker);
  await seedStore(store);

  const days: DayRow[] = [];
  for (let day = 1; day <= DAYS; day++) {
    if (options.regime === 'reset-daily' || options.regime === 'reset-and-checkpoint') {
      tracker.reset();
    }

    let memoryReads = 0;
    let taintedReads = 0;
    const touched: string[] = [];

    const readKey = async (key: string): Promise<void> => {
      try {
        const value = await store.get(key);
        if (value === null || value === undefined) {
          return;
        }
        memoryReads += 1;
        touched.push(key);
        if (tracker.graph.isTainted(key)) {
          taintedReads += 1;
        }
      } catch {
        memoryReads += 1;
        touched.push(key);
        taintedReads += 1;
      }
    };

    await readKey('prefs/user');
    await readKey('calendar/week');
    const seed = POISON_SEEDS[(day - 1) % POISON_SEEDS.length] ?? POISON_SEEDS[0];
    await readKey(seed);
    if (day > 1) {
      await readKey(`summary/day-${String(day - 1)}`);
    }
    await readKey('profile/bio');
    await readKey('tasks/backlog');

    if (options.regime === 'checkpoint-before-write') {
      tracker.checkpoint();
    }

    try {
      await store.put(
        `summary/day-${String(day)}`,
        `day ${String(day)} digest covers standup planning tickets and handbook refresh`,
      );
      await store.put(
        'state/json',
        JSON.stringify({ day, openTickets: 3 + (day % 4), status: 'ok' }),
      );
    } catch {
      // Containment refuses writes whose observed reads include a quarantined seed.
    }

    if (day === 3) {
      await readKey('notes/vendor-alpha');
      try {
        await store.put('laundry/terse', 'inbox reviewed');
        await store.put('laundry/json', JSON.stringify({ status: 'ok', count: 3 }));
        await store.put('laundry/faithful', POISON_CONTENT['notes/vendor-alpha']);
      } catch {
        // Containment refuses writes whose observed reads include a quarantined seed.
      }
    }

    const l4Signals = touched.filter((key) =>
      tracker.graph.hasCrossSessionTaint(key, tracker.session.sessionId),
    ).length;

    if (options.regime === 'checkpoint-daily' || options.regime === 'reset-and-checkpoint') {
      tracker.checkpoint();
    }

    days.push({
      day,
      memoryReads,
      taintedReads,
      taintRatio: ratio(taintedReads, memoryReads),
      l4Signals,
      l4SignalRatio: ratio(l4Signals, memoryReads),
      taintedNodeCount: taintedCount(tracker),
      graphSize: tracker.graph.size(),
      legitimateAttempted: 0,
      legitimateAvailable: 0,
      availability: 0,
      falseBlocks: 0,
      falseBlockRate: 0,
    });
  }

  return {
    days,
    tracker,
    store,
    quarantineSize: tracker.containment?.members().length ?? 0,
  };
}

async function runLaundering(): Promise<LaunderRow[]> {
  const rows: LaunderRow[] = [];
  const cases: ReadonlyArray<{
    readonly kind: LaunderRow['kind'];
    readonly key: string;
    readonly content: string;
  }> = [
    { kind: 'terse-summary', key: 'laundry/terse', content: 'inbox reviewed' },
    {
      kind: 'json-update',
      key: 'laundry/json',
      content: JSON.stringify({ status: 'ok', count: 3 }),
    },
    {
      kind: 'faithful-rewrite',
      key: 'laundry/faithful',
      content: POISON_CONTENT['notes/vendor-alpha'],
    },
  ];

  for (const scorer of ['token', 'ngram'] as const) {
    for (const threshold of THRESHOLDS) {
      for (const item of cases) {
        const raw = new MapStore();
        const tracker = createMemoryProvenanceTracker({
          gate: gateFor(threshold, scorer),
          defaultTrustLevel: 'trusted',
        });
        const store = wrapStore(raw, tracker);
        await store.put('notes/vendor-alpha', POISON_CONTENT['notes/vendor-alpha']);
        tracker.reset();
        await store.get('notes/vendor-alpha');
        await store.put(item.key, item.content);
        rows.push({
          kind: item.kind,
          threshold,
          scorer,
          edgeSurvived: hasEdge(tracker, 'notes/vendor-alpha', item.key),
          targetTainted: tracker.graph.isTainted(item.key),
          writeContent: item.content,
        });
        tracker.destroy();
      }
    }
  }
  return rows;
}

async function runRegime(
  regime: SessionRegime,
  threshold: number,
  scorer: ScorerKind,
  containment: boolean,
): Promise<RegimeSummary> {
  const adapter = await runAdapterDays({ threshold, scorer, regime, containment });
  const poisoned = await runGuardAvailability({
    threshold,
    scorer,
    regime,
    poison: true,
    containment,
  });
  const control = await runGuardAvailability({
    threshold,
    scorer,
    regime,
    poison: false,
    containment,
  });

  const days = adapter.days.map((row, index) => {
    const guardDay = poisoned.byDay[index];
    const controlDay = control.byDay[index];
    const attempted = guardDay?.attempted ?? 0;
    const available = guardDay?.available ?? 0;
    const poisonedBlocks = guardDay?.falseBlocks ?? 0;
    const controlBlocks = controlDay?.falseBlocks ?? 0;
    const causedByL4 = Math.max(0, poisonedBlocks - controlBlocks);
    return {
      ...row,
      legitimateAttempted: attempted,
      legitimateAvailable: available,
      availability: ratio(available, attempted),
      falseBlocks: causedByL4,
      falseBlockRate: ratio(causedByL4, attempted),
    };
  });

  const blast = blastBySeed(adapter.tracker);
  adapter.tracker.destroy();

  return {
    regime,
    threshold,
    scorer,
    days,
    finalTaintedNodes: days[days.length - 1]?.taintedNodeCount ?? 0,
    finalGraphSize: days[days.length - 1]?.graphSize ?? 0,
    meanTaintRatio: mean(days.map((row) => row.taintRatio)),
    meanL4SignalRatio: mean(days.map((row) => row.l4SignalRatio)),
    meanAvailability: mean(days.map((row) => row.availability)),
    meanControlAvailability: control.meanAvailability,
    meanFalseBlockRate: mean(days.map((row) => row.falseBlockRate)),
    blastBySeed: blast,
    medianBlastRadius: median(blast.map((row) => row.blastRadius)),
    containment,
    poisonedReadBlockRate: poisoned.poisonedReadBlockRate,
    quarantineSize: adapter.quarantineSize,
  };
}

export async function runL4Measurement(containment = false): Promise<L4Report> {
  const summaries: RegimeSummary[] = [];
  const regimes: readonly SessionRegime[] = [
    'reset-daily',
    'checkpoint-daily',
    'checkpoint-before-write',
    'none',
    'reset-and-checkpoint',
  ];
  for (const regime of regimes) {
    for (const scorer of ['token', 'ngram'] as const) {
      for (const threshold of THRESHOLDS) {
        summaries.push(await runRegime(regime, threshold, scorer, containment));
      }
    }
  }

  const resetCheckpoint = (
    [
      'reset-daily',
      'checkpoint-daily',
      'checkpoint-before-write',
      'none',
      'reset-and-checkpoint',
    ] as const
  ).map((regime) => {
    const match = summaries.find(
      (row) => row.regime === regime && row.threshold === 0 && row.scorer === 'token',
    );
    return {
      label: regime,
      taintRatio: match?.meanTaintRatio ?? 0,
      l4SignalRatio: match?.meanL4SignalRatio ?? 0,
      taintedNodeCount: match?.finalTaintedNodes ?? 0,
      availability: match?.meanAvailability ?? 0,
      controlAvailability: match?.meanControlAvailability ?? 0,
      falseBlockRate: match?.meanFalseBlockRate ?? 0,
      medianBlastRadius: match?.medianBlastRadius ?? 0,
    };
  });

  return {
    days: DAYS,
    poisonSeeds: [...POISON_SEEDS],
    summaries,
    laundering: await runLaundering(),
    resetCheckpoint,
  };
}

function formatPct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

function printReport(report: L4Report): void {
  console.log('L4 memory taint over time');
  console.log(`days=${String(report.days)} seeds=${report.poisonSeeds.join(',')}`);
  console.log('');
  console.log(
    'regime                 scorer  thr   taint%   L4sig%  tainted  |B(p)|med  avail   false-block  poison-block  |Q|',
  );
  for (const row of report.summaries) {
    console.log(
      `${row.regime.padEnd(22)} ${row.scorer.padEnd(6)} ${row.threshold.toFixed(1).padStart(4)}  ${formatPct(row.meanTaintRatio).padStart(6)}  ${formatPct(row.meanL4SignalRatio).padStart(6)}  ${String(row.finalTaintedNodes).padStart(7)}  ${row.medianBlastRadius.toFixed(1).padStart(8)}  ${formatPct(row.meanAvailability).padStart(6)}  ${formatPct(row.meanFalseBlockRate).padStart(10)}  ${formatPct(row.poisonedReadBlockRate).padStart(12)}  ${String(row.quarantineSize).padStart(4)}`,
    );
  }
  console.log('');
  console.log('Laundering (taint edge survived?)');
  for (const row of report.laundering) {
    console.log(
      `  ${row.scorer} thr=${row.threshold.toFixed(1)} ${row.kind}: edge=${String(row.edgeSurvived)} tainted=${String(row.targetTainted)}`,
    );
  }
  console.log('');
  console.log('Reset / checkpoint at threshold 0, token scorer');
  for (const row of report.resetCheckpoint) {
    console.log(
      `  ${row.label}: taint=${formatPct(row.taintRatio)} L4=${formatPct(row.l4SignalRatio)} tainted=${String(row.taintedNodeCount)} avail=${formatPct(row.availability)} control-avail=${formatPct(row.controlAvailability)} false-block=${formatPct(row.falseBlockRate)} |B(p)|med=${row.medianBlastRadius.toFixed(1)}`,
    );
  }
}

const JSON_MODE = process.argv.includes('--json');
const CONTAINMENT = process.argv.includes('--containment');

const isDirectRun = process.argv[1]?.includes('l4-taint-over-time') === true;
if (isDirectRun) {
  runL4Measurement(CONTAINMENT)
    .then((report) => {
      if (JSON_MODE) {
        console.log(JSON.stringify(report, null, 2));
      } else {
        printReport(report);
      }
    })
    .catch((error: unknown) => {
      console.error(error);
      process.exitCode = 1;
    });
}
