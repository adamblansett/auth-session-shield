import {
  type EnvironmentInjector,
  createEnvironmentInjector,
  runInInjectionContext,
} from '@angular/core';
import { describe, expect, it } from 'vitest';
import { createAuthSessionShield } from '../src/index.js';
import {
  createAuthSessionSignals,
  injectAuthSession,
  provideAuthSession,
} from '../src/angular/index.js';

describe('Angular adapter', () => {
  it('provides and injects AuthSessionShield via EnvironmentInjector and updates signals', async () => {
    const shield = createAuthSessionShield<{ email: string }>({
      initialSession: {
        accessToken: 'ng-tok-1',
        expiresAt: Date.now() + 120_000,
        user: { email: 'linus@example.com' },
      },
      refreshSession: async () => ({
        accessToken: 'ng-tok-2',
        expiresAt: Date.now() + 300_000,
        user: { email: 'linus@example.com' },
      }),
    });

    const envInjector = createEnvironmentInjector(
      [provideAuthSession(shield)],
      null as unknown as EnvironmentInjector,
    );

    const signals = runInInjectionContext(envInjector, () => {
      const injected = injectAuthSession<{ email: string }>();
      expect(injected).toBe(shield);
      return createAuthSessionSignals<{ email: string }>();
    });

    expect(signals.status()).toBe('authenticated');
    expect(signals.isAuthenticated()).toBe(true);
    expect(signals.accessToken()).toBe('ng-tok-1');
    expect(signals.user()).toEqual({ email: 'linus@example.com' });

    await signals.refresh();
    expect(signals.accessToken()).toBe('ng-tok-2');

    await signals.logout('ng_logout');
    expect(signals.status()).toBe('anonymous');
    expect(signals.isAuthenticated()).toBe(false);

    // Destroy injector and confirm subscription cleanup stops further signal updates
    envInjector.destroy();
    shield.setSession({
      accessToken: 'ng-tok-after-destroy',
      expiresAt: Date.now() + 120_000,
    });
    expect(signals.accessToken()).toBeUndefined();

    shield.destroy();
  });
});
