import { describe, expect, it, vi } from 'vitest';
import {
  BroadcastChannelTabSync,
  MemoryTabSyncBus,
  createAuthSessionShield,
  type TabSyncMessage,
} from '../src/index.js';

function createTestJwt(expSeconds: number): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString(
    'base64url',
  );
  const payload = Buffer.from(
    JSON.stringify({ sub: 'user-1', exp: expSeconds }),
  ).toString('base64url');
  return `${header}.${payload}.sig`;
}

describe('AuthSessionShield & TabSync', () => {
  it('deduplicates 10-way concurrent 401 responses into a single refreshSession invocation', async () => {
    const clock = 100_000;
    let refreshCalls = 0;
    let fetchCalls = 0;

    const shield = createAuthSessionShield<{ email: string }>({
      now: () => clock,
      initialSession: {
        accessToken: 'expired-on-server',
        expiresAt: clock + 300_000,
        user: { email: 'ada@example.com' },
      },
      refreshSession: async () => {
        refreshCalls += 1;
        await new Promise((resolve) => setTimeout(resolve, 15));
        return {
          accessToken: 'fresh-token-2',
          expiresAt: clock + 300_000,
          user: { email: 'ada@example.com' },
        };
      },
      fetch: async (_input, init) => {
        fetchCalls += 1;
        const headers = new Headers(init?.headers);
        const auth = headers.get('Authorization');
        if (auth === 'Bearer fresh-token-2') {
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        }
        return new Response(JSON.stringify({ error: 'unauthorized' }), {
          status: 401,
        });
      },
    });

    const responses = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        shield.fetchWithSession(`https://api.example.test/items/${idx}`),
      ),
    );

    expect(refreshCalls).toBe(1);
    expect(fetchCalls).toBe(20);
    expect(responses.every((r) => r.status === 200)).toBe(true);
    expect(shield.getSnapshot().accessToken).toBe('fresh-token-2');
    shield.destroy();
  });

  it('auto-attaches Authorization and CSRF headers on mutating requests and never loops on repeated 401', async () => {
    const clock = 50_000;
    const seenHeaders: Array<{ auth: string | null; csrf: string | null }> = [];
    let refreshCalls = 0;

    const shield = createAuthSessionShield({
      now: () => clock,
      csrfToken: () => 'csrf-xyz',
      csrfHeaderName: 'X-XSRF-TOKEN',
      initialSession: {
        accessToken: 'tok-initial',
        expiresAt: clock + 300_000,
      },
      refreshSession: async () => {
        refreshCalls += 1;
        return {
          accessToken: 'tok-still-rejected',
          expiresAt: clock + 300_000,
        };
      },
      fetch: async (_input, init) => {
        const headers = new Headers(init?.headers);
        seenHeaders.push({
          auth: headers.get('Authorization'),
          csrf: headers.get('X-XSRF-TOKEN'),
        });
        return new Response('Unauthorized', { status: 401 });
      },
    });

    const response = await shield.fetchWithSession('https://api.example.test/orders', {
      method: 'POST',
      body: JSON.stringify({ amount: 42 }),
    });

    expect(response.status).toBe(401);
    expect(refreshCalls).toBe(1);
    expect(seenHeaders).toEqual([
      { auth: 'Bearer tok-initial', csrf: 'csrf-xyz' },
      { auth: 'Bearer tok-still-rejected', csrf: 'csrf-xyz' },
    ]);
    shield.destroy();
  });

  it('proactively refreshes when session is within expirySkewMs before sending fetchWithSession', async () => {
    const clock = 200_000;
    let refreshCalls = 0;
    const authHeaders: string[] = [];

    const shield = createAuthSessionShield({
      now: () => clock,
      expirySkewMs: 30_000,
      initialSession: {
        accessToken: 'nearly-expired',
        expiresAt: clock + 10_000,
      },
      refreshSession: async () => {
        refreshCalls += 1;
        return {
          accessToken: 'proactive-fresh',
          expiresAt: clock + 300_000,
        };
      },
      fetch: async (_input, init) => {
        const headers = new Headers(init?.headers);
        authHeaders.push(headers.get('Authorization') ?? '');
        return new Response('ok', { status: 200 });
      },
    });

    const res = await shield.fetchWithSession('https://api.example.test/me');
    expect(res.status).toBe(200);
    expect(refreshCalls).toBe(1);
    expect(authHeaders).toEqual(['Bearer proactive-fresh']);
    shield.destroy();
  });

  it('deduplicates concurrent refresh across multiple tabs via MemoryTabSyncBus', async () => {
    const clock = 300_000;
    const bus = new MemoryTabSyncBus<{ name: string }>();
    let refreshInvocations = 0;

    const createTabShield = (tabId: string) =>
      createAuthSessionShield<{ name: string }>({
        tabId,
        now: () => clock,
        tabSync: bus.createTransport(tabId),
        initialSession: {
          accessToken: 'shared-stale-token',
          expiresAt: clock + 60_000,
          user: { name: 'Grace' },
        },
        refreshSession: async () => {
          refreshInvocations += 1;
          await new Promise((resolve) => setTimeout(resolve, 10));
          return {
            accessToken: 'shared-fresh-token',
            expiresAt: clock + 600_000,
            user: { name: 'Grace' },
          };
        },
      });

    const tabA = createTabShield('tab-a');
    const tabB = createTabShield('tab-b');
    const tabC = createTabShield('tab-c');

    const [snapA, snapB, snapC] = await Promise.all([
      tabA.refresh(),
      tabB.refresh(),
      tabC.refresh(),
    ]);

    expect(refreshInvocations).toBe(1);
    expect(snapA.accessToken).toBe('shared-fresh-token');
    expect(snapB.accessToken).toBe('shared-fresh-token');
    expect(snapC.accessToken).toBe('shared-fresh-token');
    expect(tabB.getSnapshot().status).toBe('authenticated');
    expect(tabC.getSnapshot().status).toBe('authenticated');

    tabA.destroy();
    tabB.destroy();
    tabC.destroy();
    bus.clear();
  });

  it('broadcasts setSession and logout across tabs via MemoryTabSyncBus', async () => {
    const bus = new MemoryTabSyncBus<{ role: string }>();
    const onLogoutB = vi.fn();

    const tabA = createAuthSessionShield<{ role: string }>({
      tabId: 'tab-a',
      tabSync: bus.createTransport('tab-a'),
    });
    const tabB = createAuthSessionShield<{ role: string }>({
      tabId: 'tab-b',
      tabSync: bus.createTransport('tab-b'),
      onLogout: onLogoutB,
    });

    tabA.setSession({
      accessToken: 'cross-tab-tok',
      expiresAt: Date.now() + 120_000,
      user: { role: 'admin' },
    });

    expect(tabB.getSnapshot().status).toBe('authenticated');
    expect(tabB.getSnapshot().accessToken).toBe('cross-tab-tok');
    expect(tabB.getSnapshot().user).toEqual({ role: 'admin' });

    await tabA.logout('manual_signout');
    expect(tabA.getSnapshot().status).toBe('anonymous');
    expect(tabB.getSnapshot().status).toBe('anonymous');
    expect(tabB.getSnapshot().reason).toBe('manual_signout');

    tabA.destroy();
    tabB.destroy();
    bus.clear();
  });

  it('falls back safely when BroadcastChannel is unavailable in SSR/Node', () => {
    vi.stubGlobal('BroadcastChannel', undefined);
    try {
      const transport = new BroadcastChannelTabSync({ channelName: 'ssr-test' });
      const handler = vi.fn();
      const unsub = transport.subscribe(handler);

      expect(transport.isSupported).toBe(false);
      expect(() =>
        transport.send({
          type: 'LOGOUT',
          senderId: 'tab-ssr',
          timestamp: 1,
        }),
      ).not.toThrow();

      unsub();
      transport.close();
      expect(handler).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('propagates refresh failure across tabs and marks all waiting tabs expired', async () => {
    const bus = new MemoryTabSyncBus();
    const tabA = createAuthSessionShield({
      tabId: 'tab-a',
      tabSync: bus.createTransport('tab-a'),
      initialSession: { accessToken: 'tok-1', expiresAt: Date.now() + 60_000 },
      refreshSession: async () => {
        await new Promise((resolve) => setTimeout(resolve, 10));
        throw new Error('refresh token revoked');
      },
    });
    const tabB = createAuthSessionShield({
      tabId: 'tab-b',
      tabSync: bus.createTransport('tab-b'),
      initialSession: { accessToken: 'tok-1', expiresAt: Date.now() + 60_000 },
      refreshSession: async () => {
        throw new Error('should not be called');
      },
    });

    const results = await Promise.allSettled([tabA.refresh(), tabB.refresh()]);
    expect(results[0]?.status).toBe('rejected');
    expect(results[1]?.status).toBe('rejected');
    expect(tabA.getSnapshot().status).toBe('expired');
    expect(tabB.getSnapshot().status).toBe('expired');

    tabA.destroy();
    tabB.destroy();
    bus.clear();
  });

  it('does not silently refresh after idle timeout on fetchWithSession', async () => {
    let clock = 10_000;
    const refreshSession = vi.fn(async () => ({
      accessToken: 'should-not-mint',
      expiresAt: clock + 60_000,
    }));

    const shield = createAuthSessionShield({
      now: () => clock,
      idleTimeoutMs: 30_000,
      initialSession: {
        accessToken: 'tok-idle',
        expiresAt: clock + 600_000,
      },
      refreshSession,
      fetch: async () => new Response('Unauthorized', { status: 401 }),
    });

    clock += 40_000;
    const res = await shield.fetchWithSession('https://api.example.test/secret');
    expect(res.status).toBe(401);
    expect(refreshSession).not.toHaveBeenCalled();
    expect(shield.getSnapshot().status).toBe('expired');
    expect(shield.getSnapshot().reason).toBe('idle_timeout');
    shield.destroy();
  });

  it('auto-extracts expiresAt from JWT accessToken across initialSession, setSession, and refreshSession', async () => {
    const clock = 1_700_000_000_000; // 1_700_000_000 s
    const initialJwt = createTestJwt(1_700_000_120);
    const updatedJwt = createTestJwt(1_700_000_300);
    const refreshedJwt = createTestJwt(1_700_000_600);

    const shield = createAuthSessionShield({
      now: () => clock,
      autoExtractJwtExpiry: true,
      initialSession: { accessToken: initialJwt },
      refreshSession: async () => ({ accessToken: refreshedJwt }),
    });

    expect(shield.getSnapshot().expiresAt).toBe(1_700_000_120_000);
    expect(shield.getSnapshot().status).toBe('authenticated');

    // Does not overwrite explicit expiresAt when provided
    const explicitSnap = shield.setSession({
      accessToken: updatedJwt,
      expiresAt: clock + 45_000,
    });
    expect(explicitSnap.expiresAt).toBe(clock + 45_000);

    // Extracts automatically when expiresAt is omitted
    const autoSnap = shield.setSession({ accessToken: updatedJwt });
    expect(autoSnap.expiresAt).toBe(1_700_000_300_000);

    // Extracts automatically from refreshSession result
    const refreshedSnap = await shield.refresh();
    expect(refreshedSnap.expiresAt).toBe(1_700_000_600_000);
    shield.destroy();
  });

  it('handles opaque or already-expired JWTs safely when autoExtractJwtExpiry is enabled', () => {
    const clock = 1_700_000_500_000;
    const expiredJwt = createTestJwt(1_700_000_100);

    const shield = createAuthSessionShield({
      now: () => clock,
      autoExtractJwtExpiry: true,
    });

    // Opaque token leaves expiresAt undefined without throwing
    const opaqueSnap = shield.setSession({ accessToken: 'opaque-token-123' });
    expect(opaqueSnap.status).toBe('authenticated');
    expect(opaqueSnap.expiresAt).toBeUndefined();

    // Already-expired JWT transitions immediately to expired
    const expiredSnap = shield.setSession({ accessToken: expiredJwt });
    expect(expiredSnap.status).toBe('expired');
    expect(expiredSnap.reason).toBe('token_expired');
    shield.destroy();
  });

  it('propagates cross-tab activity heartbeat on touch() to prevent false idle timeout in peer tabs', () => {
    let clock = 10_000;
    const bus = new MemoryTabSyncBus();

    const tabA = createAuthSessionShield({
      tabId: 'tab-a',
      now: () => clock,
      idleTimeoutMs: 60_000,
      tabSync: bus.createTransport('tab-a'),
      initialSession: {
        accessToken: 'tok-heartbeat',
        expiresAt: clock + 600_000,
      },
    });
    const tabB = createAuthSessionShield({
      tabId: 'tab-b',
      now: () => clock,
      idleTimeoutMs: 60_000,
      tabSync: bus.createTransport('tab-b'),
      initialSession: {
        accessToken: 'tok-heartbeat',
        expiresAt: clock + 600_000,
      },
    });

    // User interacts in Tab A at +45s; Tab B receives the heartbeat
    clock += 45_000; // 55_000
    tabA.touch();
    expect(tabB.getSnapshot().lastActivityAt).toBe(55_000);
    expect(tabB.getSnapshot().status).toBe('authenticated');

    // Another +30s (85_000 total: 75s since t=10_000, but only 30s since Tab A heartbeat)
    clock += 30_000;
    expect(tabB.getSnapshot().status).toBe('authenticated');

    // +35s more without any tab activity -> both expire due to idle_timeout
    clock += 35_000;
    expect(tabA.getSnapshot().status).toBe('expired');
    expect(tabB.getSnapshot().status).toBe('expired');

    tabA.destroy();
    tabB.destroy();
    bus.clear();
  });

  it('propagates cross-tab activity heartbeat during fetchWithSession()', async () => {
    let clock = 20_000;
    const bus = new MemoryTabSyncBus();

    const tabA = createAuthSessionShield({
      tabId: 'tab-a',
      now: () => clock,
      idleTimeoutMs: 60_000,
      tabSync: bus.createTransport('tab-a'),
      initialSession: { accessToken: 'tok-fetch', expiresAt: clock + 300_000 },
      fetch: async () => new Response('ok', { status: 200 }),
    });
    const tabB = createAuthSessionShield({
      tabId: 'tab-b',
      now: () => clock,
      idleTimeoutMs: 60_000,
      tabSync: bus.createTransport('tab-b'),
      initialSession: { accessToken: 'tok-fetch', expiresAt: clock + 300_000 },
    });

    clock += 40_000; // 60_000
    const res = await tabA.fetchWithSession('https://api.example.test/ping');
    expect(res.status).toBe(200);
    expect(tabB.getSnapshot().lastActivityAt).toBe(60_000);

    tabA.destroy();
    tabB.destroy();
    bus.clear();
  });

  it('respects activityHeartbeatThrottleMs and periodic heartbeatIntervalMs with cleanup on destroy()', () => {
    vi.useFakeTimers();
    try {
      let clock = 100_000;
      const sentMessages: TabSyncMessage[] = [];
      const bus = new MemoryTabSyncBus();
      const observerTransport = bus.createTransport('observer');
      observerTransport.subscribe((msg) => sentMessages.push(msg));

      const tabA = createAuthSessionShield({
        tabId: 'tab-a',
        now: () => clock,
        tabSync: bus.createTransport('tab-a'),
        activityHeartbeatThrottleMs: 10_000,
        heartbeatIntervalMs: 15_000,
        initialSession: { accessToken: 'tok-hb', expiresAt: clock + 600_000 },
      });

      // First touch sends ACTIVITY
      clock += 2_000; // 102_000
      tabA.touch();
      expect(sentMessages.filter((m) => m.type === 'ACTIVITY')).toHaveLength(1);

      // Second touch within 10_000ms throttle window is suppressed
      clock += 3_000; // 105_000
      tabA.touch();
      expect(sentMessages.filter((m) => m.type === 'ACTIVITY')).toHaveLength(1);

      // Periodic heartbeat interval fires after 15_000ms and broadcasts latest lastActivityAt
      clock += 15_000; // 120_000
      vi.advanceTimersByTime(15_000);
      const heartbeats = sentMessages.filter((m) => m.type === 'ACTIVITY');
      expect(heartbeats).toHaveLength(2);
      expect(heartbeats[1]).toMatchObject({
        type: 'ACTIVITY',
        lastActivityAt: 105_000,
      });

      // Destroy stops periodic heartbeat interval
      tabA.destroy();
      vi.advanceTimersByTime(30_000);
      expect(sentMessages.filter((m) => m.type === 'ACTIVITY')).toHaveLength(2);

      observerTransport.close?.();
      bus.clear();
    } finally {
      vi.useRealTimers();
    }
  });

  it('propagates structured logout reasons and lastLogoutReason across tabs', async () => {
    const bus = new MemoryTabSyncBus();
    const onLogoutA = vi.fn();
    const onLogoutB = vi.fn();

    const tabA = createAuthSessionShield({
      tabId: 'tab-a',
      tabSync: bus.createTransport('tab-a'),
      onLogout: onLogoutA,
      initialSession: { accessToken: 'tok-1', expiresAt: Date.now() + 120_000 },
    });
    const tabB = createAuthSessionShield({
      tabId: 'tab-b',
      tabSync: bus.createTransport('tab-b'),
      onLogout: onLogoutB,
      initialSession: { accessToken: 'tok-1', expiresAt: Date.now() + 120_000 },
    });

    await tabA.logout('revoked');
    expect(tabA.getSnapshot().status).toBe('anonymous');
    expect(tabA.getSnapshot().reason).toBe('revoked');
    expect(tabA.getSnapshot().lastLogoutReason).toBe('revoked');
    expect(tabB.getSnapshot().status).toBe('anonymous');
    expect(tabB.getSnapshot().reason).toBe('revoked');
    expect(tabB.getSnapshot().lastLogoutReason).toBe('revoked');
    expect(onLogoutA).toHaveBeenCalledWith('revoked');
    expect(onLogoutB).toHaveBeenCalledWith('revoked');

    // Re-authenticating preserves historical lastLogoutReason while clearing current reason
    tabA.setSession({ accessToken: 'tok-2', expiresAt: Date.now() + 120_000 });
    expect(tabB.getSnapshot().status).toBe('authenticated');
    expect(tabB.getSnapshot().reason).toBeUndefined();
    expect(tabB.getSnapshot().lastLogoutReason).toBe('revoked');

    // Default logout reason is 'user', plus 'idle' and 'expired'
    await tabB.logout();
    expect(tabA.getSnapshot().lastLogoutReason).toBe('user');

    tabA.setSession({ accessToken: 'tok-3', expiresAt: Date.now() + 120_000 });
    await tabA.logout('idle');
    expect(tabB.getSnapshot().lastLogoutReason).toBe('idle');

    tabA.setSession({ accessToken: 'tok-4', expiresAt: Date.now() + 120_000 });
    await tabA.logout('expired');
    expect(tabB.getSnapshot().lastLogoutReason).toBe('expired');

    tabA.destroy();
    tabB.destroy();
    bus.clear();
  });
});
