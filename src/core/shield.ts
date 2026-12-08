import { getJwtExpiresAtMs } from './jwt.js';
import {
  SessionStateMachine,
  type LogoutReason,
  type SessionData,
  type SessionListener,
  type SessionSnapshot,
} from './state-machine.js';
import {
  BroadcastChannelTabSync,
  compareRefreshClaims,
  type RefreshClaim,
  type TabSyncMessage,
  type TabSyncTransport,
} from './tab-sync.js';

export class AuthSessionError extends Error {
  readonly code: string;

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'AuthSessionError';
    this.code = code;
  }
}

export interface AuthSessionShieldOptions<TUser = Record<string, unknown>> {
  /** Refreshes the active session. Must resolve with new session credentials or throw on failure. */
  refreshSession?: () => Promise<SessionData<TUser>>;
  /** Custom fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Authorization header scheme when `accessToken` is present. Default: `'Bearer'`. */
  authorizationScheme?: string;
  /** Static CSRF token or async/sync resolver. */
  csrfToken?: string | (() => string | undefined | Promise<string | undefined>);
  /** Header name used when attaching CSRF tokens. Default: `'X-CSRF-Token'`. */
  csrfHeaderName?: string;
  /** HTTP methods that receive the CSRF header, or `'all'`. Default: `['POST', 'PUT', 'PATCH', 'DELETE']`. */
  csrfMethods?: string[] | 'all';
  /** Threshold (ms) before `expiresAt` when session becomes `expiring`. Default: `30_000`. */
  expirySkewMs?: number;
  /** Optional inactivity timeout (ms). */
  idleTimeoutMs?: number;
  /** Initial session state. */
  initialSession?: SessionData<TUser>;
  /** Proactively refresh before sending `fetchWithSession` when status is `expiring`. Default: `true`. */
  proactiveRefresh?: boolean;
  /** Automatically derive `expiresAt` from a JWT `accessToken`'s `exp` claim when `expiresAt` is omitted. Default: `false`. */
  autoExtractJwtExpiry?: boolean;
  /** Cross-tab sync transport, or `true` to use BroadcastChannelTabSync. */
  tabSync?: TabSyncTransport<TUser> | boolean;
  /** Channel name when `tabSync: true`. */
  tabChannelName?: string;
  /** Unique identifier for this tab instance. */
  tabId?: string;
  /** Delay (ms) before winning leadership claim to allow concurrent claims to settle. Default: `0` (1 microtask). */
  tabElectionDelayMs?: number;
  /** Maximum time (ms) a follower waits for a remote tab refresh before taking over. Default: `10_000`. */
  tabRefreshTimeoutMs?: number;
  /** Minimum interval (ms) between outbound cross-tab activity heartbeat broadcasts from `touch()`. Default: `0`. */
  activityHeartbeatThrottleMs?: number;
  /** Optional periodic interval (ms) for broadcasting local `lastActivityAt` heartbeats across tabs. */
  heartbeatIntervalMs?: number;
  /** Clock provider for deterministic testing. Default: `() => Date.now()`. */
  now?: () => number;
  /** Callback invoked during logout. */
  onLogout?: (reason?: LogoutReason) => void | Promise<void>;
  /** Callback invoked when a background/401 refresh attempt fails. */
  onRefreshError?: (error: unknown) => void;
}

export interface AuthSessionShield<TUser = Record<string, unknown>> {
  readonly tabId: string;
  getSnapshot(): SessionSnapshot<TUser>;
  subscribe(listener: SessionListener<TUser>): () => void;
  setSession(session: SessionData<TUser>): SessionSnapshot<TUser>;
  touch(): SessionSnapshot<TUser>;
  refresh(): Promise<SessionSnapshot<TUser>>;
  fetchWithSession(
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response>;
  logout(reason?: LogoutReason): Promise<void>;
  destroy(): void;
}

interface RemotePendingRefresh<TUser> {
  claim: RefreshClaim;
  receivedAt: number;
  waiters: Array<{
    resolve: (snapshot: SessionSnapshot<TUser>) => void;
    reject: (error: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }>;
}

const DEFAULT_CSRF_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function generateId(prefix: string): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

function waitElectionWindow(delayMs: number): Promise<void> {
  if (delayMs <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    setTimeout(resolve, delayMs);
  });
}

function resolveRequestMethod(
  input: RequestInfo | URL,
  init?: RequestInit,
): string {
  if (init?.method) {
    return init.method.toUpperCase();
  }
  if (typeof Request !== 'undefined' && input instanceof Request) {
    return input.method.toUpperCase();
  }
  return 'GET';
}

function buildHeaders(
  input: RequestInfo | URL,
  init?: RequestInit,
): Headers {
  if (init?.headers) {
    return new Headers(init.headers);
  }
  if (typeof Request !== 'undefined' && input instanceof Request) {
    return new Headers(input.headers);
  }
  return new Headers();
}

export function createAuthSessionShield<TUser = Record<string, unknown>>(
  options: AuthSessionShieldOptions<TUser> = {},
): AuthSessionShield<TUser> {
  const now = options.now ?? (() => Date.now());
  const tabId = options.tabId ?? generateId('tab');
  const authScheme = options.authorizationScheme ?? 'Bearer';
  const csrfHeaderName = options.csrfHeaderName ?? 'X-CSRF-Token';
  const csrfMethods =
    options.csrfMethods === 'all'
      ? 'all'
      : new Set(
          (options.csrfMethods ?? [...DEFAULT_CSRF_METHODS]).map((m) =>
            m.toUpperCase(),
          ),
        );
  const proactiveRefresh = options.proactiveRefresh ?? true;
  const autoExtractJwtExpiry = options.autoExtractJwtExpiry ?? false;
  const tabElectionDelayMs = Math.max(0, options.tabElectionDelayMs ?? 0);
  const tabRefreshTimeoutMs = Math.max(50, options.tabRefreshTimeoutMs ?? 10_000);
  const activityHeartbeatThrottleMs = Math.max(
    0,
    options.activityHeartbeatThrottleMs ?? 0,
  );
  const heartbeatIntervalMs =
    options.heartbeatIntervalMs !== undefined && options.heartbeatIntervalMs > 0
      ? options.heartbeatIntervalMs
      : undefined;
  const fetchImpl = options.fetch ?? globalThis.fetch;

  const normalizeSession = (session: SessionData<TUser>): SessionData<TUser> => {
    if (
      !autoExtractJwtExpiry ||
      session.expiresAt !== undefined ||
      !session.accessToken
    ) {
      return session;
    }
    const expiresAt = getJwtExpiresAtMs(session.accessToken);
    if (expiresAt === null) {
      return session;
    }
    return {
      ...session,
      expiresAt,
    };
  };

  const machine = new SessionStateMachine<TUser>({
    expirySkewMs: options.expirySkewMs,
    idleTimeoutMs: options.idleTimeoutMs,
    now,
    initialSession: options.initialSession
      ? normalizeSession(options.initialSession)
      : undefined,
  });

  const ownsTransport = options.tabSync === true;
  const transport: TabSyncTransport<TUser> | undefined =
    options.tabSync === true
      ? new BroadcastChannelTabSync<TUser>({
          channelName: options.tabChannelName,
        })
      : options.tabSync || undefined;

  let inFlightRefresh: Promise<SessionSnapshot<TUser>> | undefined;
  let activeRemoteRefresh: RemotePendingRefresh<TUser> | undefined;
  let requestCounter = 0;
  let lastHeartbeatSentAt: number | undefined;
  let lastBroadcastedActivityAt = machine.getSnapshot(false).lastActivityAt;
  let destroyed = false;

  const clearRemoteRefresh = (error?: Error): void => {
    const pending = activeRemoteRefresh;
    if (!pending) {
      return;
    }
    activeRemoteRefresh = undefined;
    for (const waiter of pending.waiters) {
      clearTimeout(waiter.timer);
      if (error) {
        waiter.reject(error);
      }
    }
  };

  const handleTabMessage = (message: TabSyncMessage<TUser>): void => {
    if (destroyed || message.senderId === tabId) {
      return;
    }

    switch (message.type) {
      case 'SESSION_UPDATED': {
        machine.setSession(normalizeSession(message.session));
        break;
      }
      case 'ACTIVITY': {
        if (typeof message.lastActivityAt === 'number') {
          machine.syncActivity(message.lastActivityAt);
        }
        break;
      }
      case 'LOGOUT': {
        const reason: LogoutReason = message.reason ?? 'user';
        clearRemoteRefresh(
          new AuthSessionError('LOGOUT_IN_OTHER_TAB', 'Logged out in another tab'),
        );
        const prev = machine.getSnapshot(false);
        machine.logout(reason);
        if (prev.status !== 'anonymous' || prev.lastLogoutReason !== reason) {
          void Promise.resolve(options.onLogout?.(reason)).catch(() => {});
        }
        break;
      }
      case 'EXPIRED': {
        clearRemoteRefresh(
          new AuthSessionError('SESSION_EXPIRED', 'Session expired in another tab'),
        );
        machine.expire(message.reason ?? 'token_expired');
        break;
      }
      case 'REFRESH_CLAIM': {
        const incomingClaim: RefreshClaim = {
          senderId: message.senderId,
          timestamp: message.timestamp,
          requestId: message.requestId,
          leaseMs: message.leaseMs,
        };

        if (
          !activeRemoteRefresh ||
          compareRefreshClaims(incomingClaim, activeRemoteRefresh.claim) < 0
        ) {
          if (activeRemoteRefresh) {
            clearRemoteRefresh(
              new AuthSessionError(
                'LEADER_SUPERSEDED',
                'Refresh claim superseded by higher-priority tab',
              ),
            );
          }
          activeRemoteRefresh = {
            claim: incomingClaim,
            receivedAt: now(),
            waiters: [],
          };
        }
        break;
      }
      case 'REFRESH_RESULT': {
        if (
          activeRemoteRefresh &&
          activeRemoteRefresh.claim.requestId === message.requestId
        ) {
          const pending = activeRemoteRefresh;
          activeRemoteRefresh = undefined;

          if (message.ok && message.session) {
            const snapshot = machine.setSession(normalizeSession(message.session));
            for (const waiter of pending.waiters) {
              clearTimeout(waiter.timer);
              waiter.resolve(snapshot);
            }
          } else {
            const err = new AuthSessionError(
              'REFRESH_FAILED',
              message.error ?? 'Session refresh failed in peer tab',
            );
            machine.failRefresh('refresh_failed');
            for (const waiter of pending.waiters) {
              clearTimeout(waiter.timer);
              waiter.reject(err);
            }
          }
        } else if (message.ok && message.session) {
          machine.setSession(normalizeSession(message.session));
        }
        break;
      }
    }
  };

  const unsubscribeTransport = transport?.subscribe(handleTabMessage);

  const broadcastActivity = (lastActivityAt: number, force = false): void => {
    if (!transport || destroyed) {
      return;
    }
    const currentTime = now();
    if (
      !force &&
      activityHeartbeatThrottleMs > 0 &&
      lastHeartbeatSentAt !== undefined &&
      currentTime - lastHeartbeatSentAt < activityHeartbeatThrottleMs
    ) {
      return;
    }
    lastHeartbeatSentAt = currentTime;
    lastBroadcastedActivityAt = lastActivityAt;
    transport.send({
      type: 'ACTIVITY',
      senderId: tabId,
      timestamp: currentTime,
      lastActivityAt,
    });
  };

  let heartbeatTimer: ReturnType<typeof setInterval> | undefined;
  if (heartbeatIntervalMs !== undefined && transport) {
    heartbeatTimer = setInterval(() => {
      if (destroyed) {
        return;
      }
      const snapshot = machine.getSnapshot(true);
      if (snapshot.status === 'anonymous' || snapshot.status === 'expired') {
        return;
      }
      if (
        snapshot.lastActivityAt > lastBroadcastedActivityAt ||
        lastHeartbeatSentAt === undefined ||
        now() - lastHeartbeatSentAt >= heartbeatIntervalMs
      ) {
        broadcastActivity(snapshot.lastActivityAt, true);
      }
    }, heartbeatIntervalMs);
    if (
      typeof heartbeatTimer === 'object' &&
      heartbeatTimer !== null &&
      'unref' in heartbeatTimer &&
      typeof (heartbeatTimer as { unref?: () => void }).unref === 'function'
    ) {
      (heartbeatTimer as { unref: () => void }).unref();
    }
  }

  const isRemoteClaimActive = (): boolean => {
    if (!activeRemoteRefresh) {
      return false;
    }
    const elapsed = now() - activeRemoteRefresh.receivedAt;
    if (elapsed >= activeRemoteRefresh.claim.leaseMs) {
      clearRemoteRefresh(
        new AuthSessionError('LEADER_LEASE_EXPIRED', 'Remote refresh lease expired'),
      );
      return false;
    }
    return true;
  };

  const waitForRemoteRefresh = (
    pending: RemotePendingRefresh<TUser>,
  ): Promise<SessionSnapshot<TUser>> => {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = pending.waiters.findIndex((w) => w.timer === timer);
        if (idx >= 0) {
          pending.waiters.splice(idx, 1);
        }
        if (activeRemoteRefresh === pending) {
          activeRemoteRefresh = undefined;
        }
        reject(
          new AuthSessionError(
            'TAB_REFRESH_TIMEOUT',
            'Timed out waiting for peer tab refresh result',
          ),
        );
      }, tabRefreshTimeoutMs);

      pending.waiters.push({ resolve, reject, timer });
    });
  };

  const executeLocalRefresh = async (
    claim?: RefreshClaim,
  ): Promise<SessionSnapshot<TUser>> => {
    if (!options.refreshSession) {
      const error = new AuthSessionError(
        'REFRESH_UNCONFIGURED',
        'No refreshSession handler configured',
      );
      machine.failRefresh('refresh_unconfigured');
      if (claim && transport) {
        transport.send({
          type: 'REFRESH_RESULT',
          senderId: tabId,
          timestamp: now(),
          requestId: claim.requestId,
          ok: false,
          error: error.message,
        });
      }
      throw error;
    }

    machine.beginRefresh();
    try {
      const nextSession = normalizeSession(await options.refreshSession());
      const snapshot = machine.setSession(nextSession);

      if (claim && transport) {
        transport.send({
          type: 'REFRESH_RESULT',
          senderId: tabId,
          timestamp: now(),
          requestId: claim.requestId,
          ok: true,
          session: nextSession,
        });
      }

      return snapshot;
    } catch (err) {
      machine.failRefresh('refresh_failed');
      const message =
        err instanceof Error ? err.message : 'Session refresh failed';

      if (claim && transport) {
        transport.send({
          type: 'REFRESH_RESULT',
          senderId: tabId,
          timestamp: now(),
          requestId: claim.requestId,
          ok: false,
          error: message,
        });
      }

      if (err instanceof AuthSessionError) {
        throw err;
      }
      throw new AuthSessionError('REFRESH_FAILED', message, { cause: err });
    }
  };

  const refresh = async (): Promise<SessionSnapshot<TUser>> => {
    if (destroyed) {
      throw new AuthSessionError(
        'SHIELD_DESTROYED',
        'Cannot refresh after auth session shield is destroyed',
      );
    }

    if (inFlightRefresh) {
      return inFlightRefresh;
    }

    const run = (async (): Promise<SessionSnapshot<TUser>> => {
      if (!transport) {
        return executeLocalRefresh();
      }

      if (isRemoteClaimActive() && activeRemoteRefresh) {
        machine.beginRefresh();
        try {
          return await waitForRemoteRefresh(activeRemoteRefresh);
        } catch (err) {
          if (
            err instanceof AuthSessionError &&
            err.code === 'TAB_REFRESH_TIMEOUT'
          ) {
            return executeLocalRefresh();
          }
          throw err;
        }
      }

      requestCounter += 1;
      const claim: RefreshClaim = {
        senderId: tabId,
        timestamp: now(),
        requestId: `${tabId}-req-${requestCounter}`,
        leaseMs: tabRefreshTimeoutMs,
      };

      transport.send({
        type: 'REFRESH_CLAIM',
        senderId: claim.senderId,
        timestamp: claim.timestamp,
        requestId: claim.requestId,
        leaseMs: claim.leaseMs,
      });

      await waitElectionWindow(tabElectionDelayMs);

      if (
        isRemoteClaimActive() &&
        activeRemoteRefresh &&
        compareRefreshClaims(activeRemoteRefresh.claim, claim) < 0
      ) {
        machine.beginRefresh();
        try {
          return await waitForRemoteRefresh(activeRemoteRefresh);
        } catch (err) {
          if (
            err instanceof AuthSessionError &&
            err.code === 'TAB_REFRESH_TIMEOUT'
          ) {
            return executeLocalRefresh(claim);
          }
          throw err;
        }
      }

      return executeLocalRefresh(claim);
    })();

    inFlightRefresh = run;
    try {
      return await run;
    } finally {
      if (inFlightRefresh === run) {
        inFlightRefresh = undefined;
      }
    }
  };

  const resolveCsrfHeaderValue = async (
    method: string,
  ): Promise<string | undefined> => {
    if (!options.csrfToken) {
      return undefined;
    }
    if (csrfMethods !== 'all' && !csrfMethods.has(method)) {
      return undefined;
    }
    if (typeof options.csrfToken === 'function') {
      return options.csrfToken();
    }
    return options.csrfToken;
  };

  const prepareRequestInit = async (
    input: RequestInfo | URL,
    init: RequestInit | undefined,
    snapshot: SessionSnapshot<TUser>,
  ): Promise<RequestInit> => {
    const method = resolveRequestMethod(input, init);
    const headers = buildHeaders(input, init);

    if (snapshot.accessToken && !headers.has('Authorization')) {
      headers.set('Authorization', `${authScheme} ${snapshot.accessToken}`);
    }

    const csrfValue = await resolveCsrfHeaderValue(method);
    if (csrfValue && !headers.has(csrfHeaderName)) {
      headers.set(csrfHeaderName, csrfValue);
    }

    return {
      ...init,
      headers,
    };
  };

  const touch = (): SessionSnapshot<TUser> => {
    const prev = machine.getSnapshot(false);
    const next = machine.touch();
    if (
      next.status !== 'anonymous' &&
      next.status !== 'expired' &&
      next.lastActivityAt > prev.lastActivityAt
    ) {
      broadcastActivity(next.lastActivityAt);
    } else if (prev.status !== 'expired' && next.status === 'expired') {
      transport?.send({
        type: 'EXPIRED',
        senderId: tabId,
        timestamp: now(),
        reason: next.reason,
      });
    }
    return next;
  };

  const fetchWithSession = async (
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> => {
    if (!fetchImpl) {
      throw new AuthSessionError(
        'FETCH_UNAVAILABLE',
        'No fetch implementation is available in this runtime',
      );
    }

    let snapshot = machine.getSnapshot(true);
    let refreshedBeforeSend = false;

    if (
      proactiveRefresh &&
      snapshot.status === 'expiring' &&
      options.refreshSession
    ) {
      try {
        snapshot = await refresh();
        refreshedBeforeSend = true;
      } catch (err) {
        options.onRefreshError?.(err);
        throw err;
      }
    }

    if (snapshot.status !== 'anonymous' && snapshot.status !== 'expired') {
      snapshot = touch();
    }

    const firstInit = await prepareRequestInit(input, init, snapshot);
    const response = await fetchImpl(input, firstInit);

    if (
      response.status !== 401 ||
      refreshedBeforeSend ||
      !options.refreshSession ||
      (snapshot.status === 'expired' && snapshot.reason === 'idle_timeout')
    ) {
      return response;
    }

    let refreshedSnapshot: SessionSnapshot<TUser>;
    try {
      refreshedSnapshot = await refresh();
    } catch (err) {
      options.onRefreshError?.(err);
      return response;
    }

    const retryInit = await prepareRequestInit(input, init, refreshedSnapshot);
    return fetchImpl(input, retryInit);
  };

  return {
    tabId,
    getSnapshot: () => machine.getSnapshot(true),
    subscribe: (listener) => machine.subscribe(listener),
    setSession: (session) => {
      const normalized = normalizeSession(session);
      const snapshot = machine.setSession(normalized);
      transport?.send({
        type: 'SESSION_UPDATED',
        senderId: tabId,
        timestamp: now(),
        session: normalized,
      });
      return snapshot;
    },
    touch,
    refresh,
    fetchWithSession,
    logout: async (reason: LogoutReason = 'user') => {
      clearRemoteRefresh(
        new AuthSessionError('SESSION_LOGGED_OUT', 'Session logged out'),
      );
      machine.logout(reason);
      transport?.send({
        type: 'LOGOUT',
        senderId: tabId,
        timestamp: now(),
        reason,
      });
      await options.onLogout?.(reason);
    },
    destroy: () => {
      if (destroyed) {
        return;
      }
      destroyed = true;
      if (heartbeatTimer !== undefined) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = undefined;
      }
      clearRemoteRefresh(
        new AuthSessionError('SHIELD_DESTROYED', 'Auth session shield destroyed'),
      );
      unsubscribeTransport?.();
      if (ownsTransport) {
        transport?.close?.();
      }
    },
  };
}
