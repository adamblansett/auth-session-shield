import {
  createContext,
  createElement,
  useContext,
  useMemo,
  useSyncExternalStore,
  type ReactElement,
  type ReactNode,
} from 'react';
import type {
  AuthSessionShield,
  LogoutReason,
  SessionData,
  SessionSnapshot,
  SessionStatus,
} from '../index.js';

const AuthSessionContext = createContext<AuthSessionShield<unknown> | null>(
  null,
);

export interface AuthSessionProviderProps<TUser = Record<string, unknown>> {
  shield: AuthSessionShield<TUser>;
  children?: ReactNode;
}

export function AuthSessionProvider<TUser = Record<string, unknown>>(
  props: AuthSessionProviderProps<TUser>,
): ReactElement {
  return createElement(
    AuthSessionContext.Provider,
    { value: props.shield as AuthSessionShield<unknown> },
    props.children,
  );
}

export interface UseAuthSessionResult<TUser = Record<string, unknown>> {
  readonly snapshot: SessionSnapshot<TUser>;
  readonly status: SessionStatus;
  readonly isAuthenticated: boolean;
  readonly accessToken?: string;
  readonly expiresAt?: number;
  readonly user?: TUser;
  readonly lastActivityAt: number;
  readonly reason?: string;
  readonly lastLogoutReason?: LogoutReason;
  readonly shield: AuthSessionShield<TUser>;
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
  const ctx = useContext(AuthSessionContext);
  if (!ctx) {
    throw new Error(
      'useAuthSession must be used inside an <AuthSessionProvider>.',
    );
  }

  const shield = ctx as AuthSessionShield<TUser>;

  const snapshot = useSyncExternalStore(
    shield.subscribe,
    shield.getSnapshot,
    shield.getSnapshot,
  );

  return useMemo(
    () => ({
      snapshot,
      status: snapshot.status,
      isAuthenticated: snapshot.isAuthenticated,
      accessToken: snapshot.accessToken,
      expiresAt: snapshot.expiresAt,
      user: snapshot.user,
      lastActivityAt: snapshot.lastActivityAt,
      reason: snapshot.reason,
      lastLogoutReason: snapshot.lastLogoutReason,
      shield,
      refresh: shield.refresh,
      logout: shield.logout,
      touch: shield.touch,
      setSession: shield.setSession,
      fetchWithSession: shield.fetchWithSession,
    }),
    [snapshot, shield],
  );
}
