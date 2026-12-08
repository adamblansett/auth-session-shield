import {
  computed,
  getCurrentScope,
  inject,
  onScopeDispose,
  provide,
  readonly,
  shallowRef,
  type ComputedRef,
  type DeepReadonly,
  type InjectionKey,
  type Ref,
} from 'vue';
import type {
  AuthSessionShield,
  LogoutReason,
  SessionData,
  SessionSnapshot,
  SessionStatus,
} from '../index.js';

export const AUTH_SESSION_KEY: InjectionKey<AuthSessionShield<unknown>> =
  Symbol('AUTH_SESSION_SHIELD');

export function provideAuthSession<TUser = Record<string, unknown>>(
  shield: AuthSessionShield<TUser>,
): void {
  provide(AUTH_SESSION_KEY, shield as AuthSessionShield<unknown>);
}

export interface UseAuthSessionResult<TUser = Record<string, unknown>> {
  snapshot: DeepReadonly<Ref<SessionSnapshot<TUser>>>;
  status: ComputedRef<SessionStatus>;
  isAuthenticated: ComputedRef<boolean>;
  accessToken: ComputedRef<string | undefined>;
  expiresAt: ComputedRef<number | undefined>;
  user: ComputedRef<TUser | undefined>;
  lastActivityAt: ComputedRef<number>;
  reason: ComputedRef<string | undefined>;
  lastLogoutReason: ComputedRef<LogoutReason | undefined>;
  shield: AuthSessionShield<TUser>;
  refresh: () => Promise<SessionSnapshot<TUser>>;
  logout: (reason?: LogoutReason) => Promise<void>;
  touch: () => SessionSnapshot<TUser>;
  setSession: (session: SessionData<TUser>) => SessionSnapshot<TUser>;
  fetchWithSession: (
    input: RequestInfo | URL,
    init?: RequestInit,
  ) => Promise<Response>;
}

export function useAuthSession<
  TUser = Record<string, unknown>,
>(): UseAuthSessionResult<TUser> {
  const injected = inject(AUTH_SESSION_KEY);
  if (!injected) {
    throw new Error(
      'useAuthSession() requires provideAuthSession(shield) in a parent component.',
    );
  }

  const shield = injected as AuthSessionShield<TUser>;
  const state = shallowRef<SessionSnapshot<TUser>>(shield.getSnapshot());
  const unsubscribe = shield.subscribe((next) => {
    state.value = next;
  });

  if (getCurrentScope()) {
    onScopeDispose(unsubscribe);
  }

  return {
    snapshot: readonly(state),
    status: computed(() => state.value.status),
    isAuthenticated: computed(() => state.value.isAuthenticated),
    accessToken: computed(() => state.value.accessToken),
    expiresAt: computed(() => state.value.expiresAt),
    user: computed(() => state.value.user),
    lastActivityAt: computed(() => state.value.lastActivityAt),
    reason: computed(() => state.value.reason),
    lastLogoutReason: computed(() => state.value.lastLogoutReason),
    shield,
    refresh: shield.refresh,
    logout: shield.logout,
    touch: shield.touch,
    setSession: shield.setSession,
    fetchWithSession: shield.fetchWithSession,
  };
}
