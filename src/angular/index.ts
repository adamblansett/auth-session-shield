import {
  DestroyRef,
  InjectionToken,
  computed,
  inject,
  signal,
  type Provider,
  type Signal,
} from '@angular/core';
import type {
  AuthSessionShield,
  LogoutReason,
  SessionData,
  SessionSnapshot,
  SessionStatus,
} from '../index.js';

export const AUTH_SESSION_SHIELD = new InjectionToken<
  AuthSessionShield<unknown>
>('AUTH_SESSION_SHIELD');

export function provideAuthSession<TUser = Record<string, unknown>>(
  shield: AuthSessionShield<TUser>,
): Provider {
  return {
    provide: AUTH_SESSION_SHIELD,
    useValue: shield as AuthSessionShield<unknown>,
  };
}

export function injectAuthSession<
  TUser = Record<string, unknown>,
>(): AuthSessionShield<TUser> {
  return inject(AUTH_SESSION_SHIELD) as AuthSessionShield<TUser>;
}

export interface AuthSessionSignals<TUser = Record<string, unknown>> {
  readonly snapshot: Signal<SessionSnapshot<TUser>>;
  readonly status: Signal<SessionStatus>;
  readonly isAuthenticated: Signal<boolean>;
  readonly accessToken: Signal<string | undefined>;
  readonly expiresAt: Signal<number | undefined>;
  readonly user: Signal<TUser | undefined>;
  readonly lastActivityAt: Signal<number>;
  readonly reason: Signal<string | undefined>;
  readonly lastLogoutReason: Signal<LogoutReason | undefined>;
  readonly shield: AuthSessionShield<TUser>;
  refresh: () => Promise<SessionSnapshot<TUser>>;
  logout: (reason?: LogoutReason) => Promise<void>;
  touch: () => SessionSnapshot<TUser>;
  setSession: (session: SessionData<TUser>) => SessionSnapshot<TUser>;
  fetchWithSession: (
    input: RequestInfo | URL,
    init?: RequestInit,
  ) => Promise<Response>;
  destroy: () => void;
}

export function createAuthSessionSignals<TUser = Record<string, unknown>>(
  shieldArg?: AuthSessionShield<TUser>,
): AuthSessionSignals<TUser> {
  const shield = shieldArg ?? injectAuthSession<TUser>();
  const snapshotSignal = signal<SessionSnapshot<TUser>>(shield.getSnapshot());

  const unsubscribe = shield.subscribe((next) => {
    snapshotSignal.set(next);
  });

  let destroyRef: DestroyRef | null = null;
  try {
    destroyRef = inject(DestroyRef, { optional: true });
  } catch {
    destroyRef = null;
  }
  destroyRef?.onDestroy(unsubscribe);

  return {
    snapshot: snapshotSignal.asReadonly(),
    status: computed(() => snapshotSignal().status),
    isAuthenticated: computed(() => snapshotSignal().isAuthenticated),
    accessToken: computed(() => snapshotSignal().accessToken),
    expiresAt: computed(() => snapshotSignal().expiresAt),
    user: computed(() => snapshotSignal().user),
    lastActivityAt: computed(() => snapshotSignal().lastActivityAt),
    reason: computed(() => snapshotSignal().reason),
    lastLogoutReason: computed(() => snapshotSignal().lastLogoutReason),
    shield,
    refresh: shield.refresh,
    logout: shield.logout,
    touch: shield.touch,
    setSession: shield.setSession,
    fetchWithSession: shield.fetchWithSession,
    destroy: unsubscribe,
  };
}
