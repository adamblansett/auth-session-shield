import { describe, expect, it, vi } from 'vitest';
import { createSessionStateMachine } from '../src/index.js';

describe('SessionStateMachine', () => {
  it('transitions through anonymous, authenticated, expiring, refreshing, expired, and logout states', () => {
    let clock = 1_000_000;
    const machine = createSessionStateMachine<{ id: string }>({
      now: () => clock,
      expirySkewMs: 30_000,
    });

    const seenStatuses: string[] = [];
    machine.subscribe((snap) => {
      seenStatuses.push(snap.status);
    });

    expect(machine.getSnapshot().status).toBe('anonymous');
    expect(machine.getSnapshot().isAuthenticated).toBe(false);

    // Login -> authenticated
    machine.setSession({
      accessToken: 'tok-1',
      expiresAt: clock + 120_000,
      user: { id: 'u1' },
    });
    expect(machine.getSnapshot().status).toBe('authenticated');
    expect(machine.getSnapshot().isAuthenticated).toBe(true);

    // Enter expiry skew window -> expiring
    clock += 95_000;
    expect(machine.evaluate().status).toBe('expiring');
    expect(machine.getSnapshot().isAuthenticated).toBe(true);

    // Begin refresh -> refreshing
    expect(machine.beginRefresh().status).toBe('refreshing');

    // Refresh succeeds -> authenticated
    machine.setSession({
      accessToken: 'tok-2',
      expiresAt: clock + 120_000,
      user: { id: 'u1' },
    });
    expect(machine.getSnapshot().status).toBe('authenticated');

    // Refresh fails -> expired
    machine.beginRefresh();
    const expired = machine.failRefresh('invalid_grant');
    expect(expired.status).toBe('expired');
    expect(expired.isAuthenticated).toBe(false);
    expect(expired.accessToken).toBeUndefined();
    expect(expired.reason).toBe('invalid_grant');

    // Logout -> anonymous
    const loggedOut = machine.logout('user_signed_out');
    expect(loggedOut.status).toBe('anonymous');
    expect(loggedOut.reason).toBe('user_signed_out');
    expect(loggedOut.lastLogoutReason).toBe('user_signed_out');

    expect(seenStatuses).toEqual([
      'authenticated',
      'expiring',
      'refreshing',
      'authenticated',
      'refreshing',
      'expired',
      'anonymous',
    ]);
  });

  it('applies syncActivity without reviving expired or anonymous sessions', () => {
    let clock = 10_000;
    const machine = createSessionStateMachine({
      now: () => clock,
      idleTimeoutMs: 60_000,
    });

    // Anonymous session ignores remote activity
    expect(machine.syncActivity(20_000).status).toBe('anonymous');

    machine.setSession({
      accessToken: 'tok-sync',
      expiresAt: clock + 500_000,
    });

    clock += 45_000; // 55_000
    const synced = machine.syncActivity(50_000);
    expect(synced.status).toBe('authenticated');
    expect(synced.lastActivityAt).toBe(50_000);

    // Older activity timestamp does not move lastActivityAt backwards
    const older = machine.syncActivity(30_000);
    expect(older.lastActivityAt).toBe(50_000);

    // Advance past idleTimeoutMs from 50_000 -> expires and cannot be revived
    clock = 120_000;
    expect(machine.getSnapshot().status).toBe('expired');
    const revived = machine.syncActivity(119_000);
    expect(revived.status).toBe('expired');
    expect(revived.lastActivityAt).toBe(50_000);
  });

  it('expires session after idleTimeoutMs and prevents touch() from reviving an idle-expired session', () => {
    let clock = 10_000;
    const listener = vi.fn();
    const machine = createSessionStateMachine({
      now: () => clock,
      idleTimeoutMs: 60_000,
      initialSession: {
        accessToken: 'tok-active',
        expiresAt: clock + 600_000,
      },
    });
    machine.subscribe(listener);

    // Active within idle window -> touch extends activity
    clock += 45_000;
    const touched = machine.touch();
    expect(touched.status).toBe('authenticated');
    expect(touched.lastActivityAt).toBe(55_000);

    // Another 45s (still < 60s since last touch!) -> remains authenticated
    clock += 45_000;
    expect(machine.getSnapshot().status).toBe('authenticated');

    // Advance past 60s of inactivity -> expires
    clock += 20_000;
    const lateTouch = machine.touch();
    expect(lateTouch.status).toBe('expired');
    expect(lateTouch.reason).toBe('idle_timeout');
    expect(lateTouch.accessToken).toBeUndefined();
    expect(listener).toHaveBeenCalled();
  });

  it('returns referentially stable snapshots when state is unchanged', () => {
    let clock = 5_000;
    const machine = createSessionStateMachine({
      now: () => clock,
      expirySkewMs: 10_000,
      initialSession: {
        accessToken: 'tok-stable',
        expiresAt: clock + 100_000,
      },
    });

    const snapA = machine.getSnapshot();
    clock += 1_000;
    const snapB = machine.getSnapshot();
    expect(snapA).toBe(snapB);
  });
});
