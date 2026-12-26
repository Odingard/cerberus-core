import { describe, it, expect } from 'vitest';
import { guardMultiAgent } from '../../src/middleware/multi-agent.js';

describe('reducing-only delegation', () => {
  it('refuses to spawn a child with tools the parent does not have', () => {
    const guarded = guardMultiAgent(
      {
        readDatabase: () => Promise.resolve('ok'),
        sendEmail: () => Promise.resolve('sent'),
      },
      {
        multiAgent: true,
        trustOverrides: [{ toolName: 'readDatabase', trustLevel: 'trusted' }],
      },
      ['sendEmail'],
      'orchestrator',
    );
    const spawn = guarded.spawnAgent('child', 'subagent', ['readDatabase', 'wireFunds'], 'task');
    expect(spawn.success).toBe(false);
    guarded.destroy();
  });
});
