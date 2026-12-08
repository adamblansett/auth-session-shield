// @vitest-environment jsdom
import { act, createElement } from 'react';
import { createRoot } from 'react-dom/client';
import { describe, expect, it } from 'vitest';
import { createAuthSessionShield } from '../src/index.js';
import {
  AuthSessionProvider,
  useAuthSession,
  type UseAuthSessionResult,
} from '../src/react/index.js';

(globalThis as Record<string, unknown>)['IS_REACT_ACT_ENVIRONMENT'] = true;

describe('React adapter', () => {
  it('subscribes to AuthSessionShield updates via AuthSessionProvider + useAuthSession', async () => {
    const shield = createAuthSessionShield<{ name: string }>({
      initialSession: {
        accessToken: 'react-tok-1',
        expiresAt: Date.now() + 120_000,
        user: { name: 'Ada' },
      },
      refreshSession: async () => ({
        accessToken: 'react-tok-2',
        expiresAt: Date.now() + 300_000,
        user: { name: 'Ada Lovelace' },
      }),
    });

    let latestSession: UseAuthSessionResult<{ name: string }> | undefined;

    function SessionBadge() {
      latestSession = useAuthSession<{ name: string }>();
      return createElement(
        'div',
        null,
        `${latestSession.status}:${latestSession.user?.name ?? 'guest'}`,
      );
    }

    const container = document.createElement('div');
    const root = createRoot(container);

    await act(async () => {
      root.render(
        createElement(
          AuthSessionProvider<{ name: string }>,
          { shield },
          createElement(SessionBadge),
        ),
      );
    });

    expect(container.textContent).toBe('authenticated:Ada');
    expect(latestSession?.isAuthenticated).toBe(true);

    await act(async () => {
      await latestSession!.refresh();
    });

    expect(container.textContent).toBe('authenticated:Ada Lovelace');
    expect(latestSession?.accessToken).toBe('react-tok-2');

    await act(async () => {
      await latestSession!.logout('signed_out');
    });

    expect(container.textContent).toBe('anonymous:guest');
    expect(latestSession?.isAuthenticated).toBe(false);

    await act(async () => {
      root.unmount();
    });
    shield.destroy();
  });

  it('throws a clear error when useAuthSession is called outside AuthSessionProvider', () => {
    function Orphan() {
      useAuthSession();
      return createElement('div', null, 'never');
    }

    const errorContainer = document.createElement('div');
    const errorRoot = createRoot(errorContainer);

    expect(() => {
      act(() => {
        errorRoot.render(createElement(Orphan));
      });
    }).toThrow('useAuthSession must be used inside an <AuthSessionProvider>.');

    act(() => {
      errorRoot.unmount();
    });
  });
});
