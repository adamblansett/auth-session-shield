// @vitest-environment jsdom
import { createApp, defineComponent, h } from 'vue';
import { describe, expect, it } from 'vitest';
import { createAuthSessionShield } from '../src/index.js';
import {
  provideAuthSession,
  useAuthSession,
  type UseAuthSessionResult,
} from '../src/vue/index.js';

describe('Vue 3 adapter', () => {
  it('provides and injects AuthSessionShield and updates reactive refs across refresh and logout', async () => {
    const shield = createAuthSessionShield<{ handle: string }>({
      initialSession: {
        accessToken: 'vue-tok-1',
        expiresAt: Date.now() + 120_000,
        user: { handle: '@grace' },
      },
      refreshSession: async () => ({
        accessToken: 'vue-tok-2',
        expiresAt: Date.now() + 300_000,
        user: { handle: '@admiral' },
      }),
    });

    let sessionRef: UseAuthSessionResult<{ handle: string }> | undefined;

    const Child = defineComponent({
      setup() {
        sessionRef = useAuthSession<{ handle: string }>();
        return () =>
          h(
            'div',
            `${sessionRef?.status.value}:${sessionRef?.user.value?.handle ?? 'anon'}`,
          );
      },
    });

    const Root = defineComponent({
      setup() {
        provideAuthSession(shield);
        return () => h(Child);
      },
    });

    const mountEl = document.createElement('div');
    const app = createApp(Root);
    app.mount(mountEl);

    expect(mountEl.textContent).toBe('authenticated:@grace');
    expect(sessionRef?.isAuthenticated.value).toBe(true);

    await sessionRef!.refresh();
    expect(sessionRef?.accessToken.value).toBe('vue-tok-2');
    expect(sessionRef?.user.value).toEqual({ handle: '@admiral' });

    await sessionRef!.logout();
    expect(sessionRef?.status.value).toBe('anonymous');
    expect(sessionRef?.isAuthenticated.value).toBe(false);

    app.unmount();
    shield.destroy();
  });
});
