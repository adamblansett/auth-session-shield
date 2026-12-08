import { describe, expect, it, vi } from 'vitest';
import {
  BroadcastChannelTabSync,
  MemoryTabSyncBus,
  createAuthSessionShield,
} from '../src/index.js';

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
});
