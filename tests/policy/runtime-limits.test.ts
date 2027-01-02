/**
 * Hard runtime limits for calls, spending, and sub-agent creation.
 */

import { describe, it, expect } from 'vitest';
import { guard } from '../../src/middleware/wrap.js';
import { guardMultiAgent } from '../../src/middleware/multi-agent.js';
import { createMemoryLimitStore, DEFAULT_RUNTIME_LIMITS } from '../../src/policy/limits.js';

const IDENTITY = {
  principal: {
    id: 'analyst',
    kind: 'human' as const,
    roles: ['analyst'],
    verified: true,
    verification: 'host-attested' as const,
  },
  verify: (): boolean => true,
};

const READ = {
  toolName: 'readDb',
  capability: 'read-private' as const,
  contentTrust: 'trusted' as const,
  arguments: [],
};

describe('runtime limits', () => {
  it('exposes defaults that need no manual setup', () => {
    expect(DEFAULT_RUNTIME_LIMITS).toEqual({
      maxCallsPerMinute: 120,
      maxCalls: 1000,
      maxSpend: 500,
      maxFinancialTransactions: 25,
      maxSubAgents: 8,
      maxDelegationDepth: 3,
      windowMs: 24 * 60 * 60 * 1000,
      currency: 'USD',
    });
  });

  it('denies calls after the total limit and does not reset with the session', async () => {
    const store = createMemoryLimitStore();
    const config = {
      identity: IDENTITY,
      policy: {
        limits: { maxCalls: 2, maxCallsPerMinute: 100 },
        limitStore: store,
        toolSchemas: [READ],
      },
    };
    const first = guard({ readDb: () => Promise.resolve('ok') }, config, []);
    await expect(first.executors.readDb?.({})).resolves.toBe('ok');
    await expect(first.executors.readDb?.({})).resolves.toBe('ok');
    first.reset();
    const blocked = await first.executors.readDb?.({});
    expect(blocked).toContain('Total call limit exceeded');
    first.destroy();

    const second = guard({ readDb: () => Promise.resolve('ok') }, config, []);
    const again = await second.executors.readDb?.({});
    expect(again).toContain('Total call limit exceeded');
    second.destroy();
  });

  it('counts concurrent calls atomically', async () => {
    const store = createMemoryLimitStore();
    const g = guard(
      { readDb: () => Promise.resolve('ok') },
      {
        identity: IDENTITY,
        policy: {
          limits: { maxCalls: 5, maxCallsPerMinute: 100 },
          limitStore: store,
          toolSchemas: [READ],
        },
      },
      [],
    );
    const results = await Promise.all(
      Array.from({ length: 12 }, () => g.executors.readDb?.({}) ?? Promise.resolve('')),
    );
    expect(results.filter((result) => result === 'ok')).toHaveLength(5);
    expect(results.filter((result) => result.includes('Total call limit exceeded'))).toHaveLength(
      7,
    );
    g.destroy();
  });

  it('fails closed when a financial amount is missing or invalid', async () => {
    let ran = false;
    const g = guard(
      {
        refund: () => {
          ran = true;
          return Promise.resolve('ok');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          holdHighImpact: false,
          toolSchemas: [
            {
              toolName: 'refund',
              capability: 'financial',
              arguments: [
                { name: 'charge', role: 'resource' },
                { name: 'amount', role: 'amount' },
              ],
            },
          ],
        },
      },
      [],
    );
    const missing = await g.executors.refund?.({ charge: 'ch_1' });
    const invalid = await g.executors.refund?.({ charge: 'ch_1', amount: 'lots' });
    expect(ran).toBe(false);
    expect(missing).toContain('no declared amount or trusted cost');
    expect(invalid).toContain('unknown or invalid');
    g.destroy();
  });

  it('counts declared array-item amounts toward the spend budget', async () => {
    let ran = false;
    const g = guard(
      {
        refund: () => {
          ran = true;
          return Promise.resolve('ok');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          holdHighImpact: false,
          limits: { maxSpend: 10 },
          toolSchemas: [
            {
              toolName: 'refund',
              capability: 'financial',
              arguments: [
                { name: 'amount', role: 'amount' },
                { name: 'items', role: 'content' },
                { name: 'items.amount', role: 'amount' },
              ],
            },
          ],
        },
      },
      [],
    );
    const blocked = await g.executors.refund?.({
      amount: 4,
      items: [{ amount: 4 }, { amount: 4 }],
    });
    expect(ran).toBe(false);
    expect(blocked).toContain('blocked before execution');
    g.destroy();
  });

  it('honors an exact non-amount role over an index-free amount declaration', async () => {
    let ran = false;
    const g = guard(
      {
        refund: () => {
          ran = true;
          return Promise.resolve('ok');
        },
      },
      {
        identity: IDENTITY,
        policy: {
          holdHighImpact: false,
          limits: { maxSpend: 10 },
          toolSchemas: [
            {
              toolName: 'refund',
              capability: 'financial',
              arguments: [
                { name: 'items', role: 'content' },
                { name: 'items.value', role: 'amount' },
                { name: 'items[0].value', role: 'content' },
              ],
            },
          ],
        },
      },
      [],
    );
    const allowed = await g.executors.refund?.({
      items: [{ value: 'batch-label' }, { value: 4 }],
    });
    expect(allowed).toBe('ok');
    expect(ran).toBe(true);
    g.destroy();
  });

  it('denies spend above the configured budget', async () => {
    const g = guard(
      { refund: () => Promise.resolve('ok') },
      {
        identity: IDENTITY,
        policy: {
          holdHighImpact: false,
          limits: { maxSpend: 10 },
          toolSchemas: [
            {
              toolName: 'refund',
              capability: 'financial',
              arguments: [{ name: 'amount', role: 'amount' }],
            },
          ],
        },
      },
      [],
    );
    await expect(g.executors.refund?.({ amount: 6 })).resolves.toBe('ok');
    const blocked = await g.executors.refund?.({ amount: 6 });
    expect(blocked).toContain('Spending limit exceeded');
    g.destroy();
  });

  it('shares sub-agent limits with the parent and caps depth', async () => {
    const store = createMemoryLimitStore();
    const g = guardMultiAgent(
      { readDb: () => Promise.resolve('ok') },
      {
        identity: IDENTITY,
        multiAgent: true,
        policy: {
          limits: { maxSubAgents: 1, maxDelegationDepth: 1 },
          limitStore: store,
          toolSchemas: [READ],
        },
      },
      [],
      'root',
    );
    expect((await g.spawnAgent('child', 'subagent', ['readDb'], 'task')).success).toBe(true);
    const second = await g.spawnAgent('other', 'subagent', ['readDb'], 'task');
    expect(second.success).toBe(false);
    expect(second.error).toContain('Sub-agent count limit exceeded');
    g.destroy();
  });

  it('uses a rolling window so daily usage cannot double across a reset', async () => {
    const { applyLimitConsume, resolveRuntimeLimits } = await import('../../src/policy/limits.js');
    const limits = resolveRuntimeLimits({
      policy: { limits: { maxCalls: 2, maxSpend: 10, windowMs: 1000 } },
    });
    const first = applyLimitConsume(
      { events: [] },
      { scopeKey: 't', limits, now: 1_000, calls: 1, spend: 6 },
    );
    const second = applyLimitConsume(first.counters, {
      scopeKey: 't',
      limits,
      now: 1_100,
      calls: 1,
      spend: 4,
    });
    expect(second.allowed).toBe(true);
    const doubled = applyLimitConsume(second.counters, {
      scopeKey: 't',
      limits,
      now: 1_500,
      calls: 1,
      spend: 1,
    });
    expect(doubled.allowed).toBe(false);
    const later = applyLimitConsume(second.counters, {
      scopeKey: 't',
      limits,
      now: 2_101,
      calls: 1,
      spend: 1,
    });
    expect(later.allowed).toBe(true);
  });

  it('prunes expired limit events even when the store is not chronological', async () => {
    const { applyLimitConsume, resolveRuntimeLimits } = await import('../../src/policy/limits.js');
    const limits = resolveRuntimeLimits({
      policy: { limits: { maxCalls: 10, windowMs: 30_000 } },
    });
    const result = applyLimitConsume(
      {
        events: [
          {
            at: 50_000,
            calls: 1,
            spend: 0,
            financialTransactions: 0,
            subAgents: 0,
          },
          {
            at: 10_000,
            calls: 9,
            spend: 0,
            financialTransactions: 0,
            subAgents: 0,
          },
        ],
      },
      { scopeKey: 't', limits, now: 70_000, calls: 1 },
    );
    expect(result.allowed).toBe(true);
    expect(result.reason).toBeUndefined();
  });

  it('rejects invalid limit configuration', () => {
    expect(() =>
      guard(
        { readDb: () => Promise.resolve('ok') },
        { policy: { limits: { maxSpend: Number.NaN }, toolSchemas: [READ] } },
        [],
      ),
    ).toThrow(/finite non-negative/);
  });

  it('rejects hex spend amounts and mismatched currencies', async () => {
    const g = guard(
      { refund: () => Promise.resolve('ok') },
      {
        identity: IDENTITY,
        policy: {
          holdHighImpact: false,
          toolSchemas: [
            {
              toolName: 'refund',
              capability: 'financial',
              currency: 'USD',
              arguments: [
                { name: 'amount', role: 'amount' },
                { name: 'currency', role: 'content' },
              ],
            },
          ],
        },
      },
      [],
    );
    const hex = await g.executors.refund?.({ amount: '0x10', currency: 'USD' });
    const euro = await g.executors.refund?.({ amount: 5, currency: 'EUR' });
    expect(hex).toContain('unknown or invalid');
    expect(euro).toContain('currency');
    g.destroy();
  });

  it('does not reset counts when the root agent is renamed', async () => {
    const store = createMemoryLimitStore();
    const config = {
      identity: { ...IDENTITY, tenantId: 'tenant-a' },
      multiAgent: true,
      policy: {
        limits: { maxCalls: 1, maxCallsPerMinute: 100 },
        limitStore: store,
        toolSchemas: [READ],
      },
    };
    const first = guardMultiAgent({ readDb: () => Promise.resolve('ok') }, config, [], 'root-a');
    await expect(first.executors.readDb?.({})).resolves.toBe('ok');
    first.destroy();
    const renamed = guardMultiAgent({ readDb: () => Promise.resolve('ok') }, config, [], 'root-b');
    const blocked = await renamed.executors.readDb?.({});
    expect(blocked).toContain('Total call limit exceeded');
    renamed.destroy();
  });
});
