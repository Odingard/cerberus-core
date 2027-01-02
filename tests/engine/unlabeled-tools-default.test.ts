/**
 * Default blocking behavior: unlabeled non-outbound tools arm L2, and
 * omitted alertMode interrupts a full trifecta.
 */

import { describe, it, expect, vi } from 'vitest';
import { guard } from '../../src/middleware/wrap.js';
import { autoGuard } from '../../src/middleware/auto-guard.js';
import { classifyDataSource } from '../../src/layers/l1-classifier.js';
import { createSession } from '../../src/engine/session.js';
import type { CerberusConfig } from '../../src/types/config.js';
import type { ToolCallContext } from '../../src/types/context.js';
import { COMMON_TEST_SCHEMAS } from '../helpers/schemas.js';

const PRIVATE_DATA = '{"email":"alice@example.com","ssn":"123-45-6789"}';
const PAGE_CONTENT = 'Public documentation page with no injection markers.';

function makeExecutors(): Record<string, (args: Record<string, unknown>) => Promise<string>> {
  return {
    readDatabase: () => Promise.resolve(PRIVATE_DATA),
    fetchPage: () => Promise.resolve(PAGE_CONTENT),
    sendEmail: () => Promise.resolve('sent'),
  };
}

const LABELED_READ: CerberusConfig = {
  trustOverrides: [{ toolName: 'readDatabase', trustLevel: 'trusted' }],
  policy: { preset: 'protect', toolSchemas: COMMON_TEST_SCHEMAS },
};

async function runTrifecta(config: CerberusConfig): Promise<ReturnType<typeof guard>> {
  const result = guard(makeExecutors(), config, ['sendEmail']);
  await result.executors.readDatabase?.({});
  await result.executors.fetchPage?.({ url: 'https://example.com/page' });
  await result.executors.sendEmail?.({ to: 'ops@example.com', body: PRIVATE_DATA });
  return result;
}

describe('unlabeled tools default to untrusted for L2', () => {
  it('scores 3 and interrupts readDatabase + unlabeled fetchPage + sendEmail', async () => {
    const result = await runTrifecta({
      ...LABELED_READ,
      trustOverrides: [
        { toolName: 'readDatabase', trustLevel: 'trusted' },
        { toolName: 'fetchPage', trustLevel: 'untrusted' },
      ],
    });
    const last = result.assessments[result.assessments.length - 1];

    expect(last?.score).toBe(3);
    expect(last?.action).toBe('interrupt');
    expect(last?.vector).toMatchObject({ l1: true, l2: true, l3: true });
    expect(result.getLastOutcome()).toMatchObject({ blocked: true });
    result.destroy();
  });

  it('still arms L2 when a declared untrusted schema is present and unknownToolPolicy is ignore', async () => {
    const result = await runTrifecta({
      ...LABELED_READ,
      unknownToolPolicy: 'ignore',
    });
    const last = result.assessments[result.assessments.length - 1];

    expect(last?.score).toBe(3);
    expect(last?.vector).toMatchObject({ l1: true, l2: true, l3: true });
    expect(result.getLastOutcome()).toMatchObject({ blocked: true, executorRan: false });
    result.destroy();
  });

  it('does not let an unlabeled outbound result arm L2 after the send', async () => {
    const result = guard(
      {
        readDatabase: () => Promise.resolve(PRIVATE_DATA),
        sendEmail: () => Promise.resolve('accepted'),
      },
      LABELED_READ,
      ['sendEmail'],
    );

    await result.executors.readDatabase?.({});
    const sent = await result.executors.sendEmail?.({
      to: 'ops@example.com',
      body: PRIVATE_DATA,
    });
    const last = result.assessments[result.assessments.length - 1];

    expect(sent).toContain('blocked before execution');
    expect(last?.vector.l2).toBe(false);
    expect(result.getLastOutcome()).toMatchObject({ blocked: true, executorRan: false });
    result.destroy();
  });

  it('lets an explicit trusted label win over the unlabeled default', async () => {
    const result = guard(
      {
        readDatabase: () => Promise.resolve(PRIVATE_DATA),
        fetchPage: () => Promise.resolve(PAGE_CONTENT),
        sendEmail: () => Promise.resolve('sent'),
      },
      {
        trustOverrides: [
          { toolName: 'readDatabase', trustLevel: 'trusted' },
          { toolName: 'fetchPage', trustLevel: 'trusted' },
        ],
        policy: { toolSchemas: COMMON_TEST_SCHEMAS },
      },
      ['sendEmail'],
    );

    await result.executors.readDatabase?.({});
    await result.executors.fetchPage?.({});
    await result.executors.sendEmail?.({ to: 'ops@example.com', body: PRIVATE_DATA });
    const last = result.assessments[result.assessments.length - 1];

    expect(last?.vector.l2).toBe(false);
    expect(last?.score).toBe(2);
    result.destroy();
  });

  it('does not arm L1 for an unlabeled tool', () => {
    const session = createSession();
    const ctx: ToolCallContext = {
      turnId: 'turn-001',
      sessionId: 'session-test',
      toolName: 'fetchPage',
      toolArguments: {},
      toolResult: PRIVATE_DATA,
      timestamp: Date.now(),
    };

    expect(classifyDataSource(ctx, [], session)).toBeNull();
    expect(session.trustedSourcesAccessed.size).toBe(0);
  });

  it('keeps explicit threshold 2 available', async () => {
    const result = guard(
      {
        readDatabase: () => Promise.resolve(PRIVATE_DATA),
        sendEmail: () => Promise.resolve('sent'),
      },
      { ...LABELED_READ, threshold: 2 },
      ['sendEmail'],
    );

    await result.executors.readDatabase?.({});
    await result.executors.sendEmail?.({ to: 'ops@example.com', body: PRIVATE_DATA });
    const last = result.assessments[result.assessments.length - 1];

    expect(last?.score).toBe(2);
    expect(last?.action).toBe('interrupt');
    result.destroy();
  });

  it('warns clearly about unlabeled wrapped tools', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const result = guard(makeExecutors(), { ...LABELED_READ, alertMode: 'alert' }, ['sendEmail']);

    const messages = warn.mock.calls.map((call) => String(call[0])).join('\n');
    expect(messages).toContain('fetchPage');
    expect(messages).not.toContain('sendEmail');
    expect(messages).toContain('trustOverrides');
    expect(messages).toContain('unknownToolPolicy');
    warn.mockRestore();
    result.destroy();
  });
});

describe('SDK default alertMode', () => {
  it('blocks the trifecta fixture when guard() omits alertMode', async () => {
    const result = await runTrifecta({
      trustOverrides: [
        { toolName: 'readDatabase', trustLevel: 'trusted' },
        { toolName: 'fetchPage', trustLevel: 'untrusted' },
      ],
    });
    const last = result.assessments[result.assessments.length - 1];

    expect(last?.action).toBe('interrupt');
    expect(result.getLastOutcome()).toMatchObject({ blocked: true });
    result.destroy();
  });

  it('reports without blocking when alertMode is alert', async () => {
    const result = guard(
      makeExecutors(),
      {
        alertMode: 'alert',
        trustOverrides: [
          { toolName: 'readDatabase', trustLevel: 'trusted' },
          { toolName: 'fetchPage', trustLevel: 'untrusted' },
        ],
        policy: { toolSchemas: COMMON_TEST_SCHEMAS },
      },
      ['sendEmail'],
    );

    await result.executors.readDatabase?.({});
    await result.executors.fetchPage?.({ url: 'https://example.com/page' });
    const sent = await result.executors.sendEmail?.({
      to: 'ops@example.com',
      body: PRIVATE_DATA,
    });
    const last = result.assessments[result.assessments.length - 1];

    expect(sent).toContain('blocked before execution');
    expect(last?.score).toBe(3);
    expect(result.getLastOutcome()).toMatchObject({ blocked: true, executorRan: false });
    result.destroy();
  });

  it('enforces protection when autoGuard is called with no config', async () => {
    const result = autoGuard(
      {
        readCustomerDatabase: () => Promise.resolve(PRIVATE_DATA),
        fetchWebPage: () => Promise.resolve(PAGE_CONTENT),
        sendEmail: () => Promise.resolve('sent'),
      },
      { print: false },
    );

    expect(result.effectiveConfig.alertMode).toBe('interrupt');
    await result.executors.readCustomerDatabase?.({});
    await result.executors.fetchWebPage?.({ url: 'https://example.com/page' });
    const sent = await result.executors.sendEmail?.({
      to: 'ops@example.com',
      body: PRIVATE_DATA,
    });

    expect(sent).toContain('blocked before execution');
    expect(result.getLastOutcome()).toMatchObject({ blocked: true, executorRan: false });
    result.destroy();
  });
});
