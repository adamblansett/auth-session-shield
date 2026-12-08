export type SessionStatus =
  | 'anonymous'
  | 'authenticated'
  | 'expiring'
  | 'refreshing'
  | 'expired';

export type LogoutReason =
  | 'user'
  | 'idle'
  | 'revoked'
  | 'expired'
  | (string & {});

export interface SessionData<TUser = Record<string, unknown>> {
  accessToken?: string;
  expiresAt?: number;
  user?: TUser;
}

export interface SessionSnapshot<TUser = Record<string, unknown>> {
  readonly status: SessionStatus;
  readonly isAuthenticated: boolean;
  readonly accessToken?: string;
  readonly expiresAt?: number;
  readonly user?: TUser;
  readonly lastActivityAt: number;
  readonly reason?: string;
  readonly lastLogoutReason?: LogoutReason;
}

export type SessionListener<TUser = Record<string, unknown>> = (
  snapshot: SessionSnapshot<TUser>,
) => void;

export interface SessionStateMachineOptions<
  TUser = Record<string, unknown>,
> {
  /** Threshold (in ms) before `expiresAt` when status enters `expiring`. Default: 30_000. */
  expirySkewMs?: number;
  /** Optional inactivity timeout (in ms). When exceeded, session transitions to `expired`. */
  idleTimeoutMs?: number;
  /** Clock provider for deterministic testing. Default: `() => Date.now()`. */
  now?: () => number;
  /** Optional initial session credentials. */
  initialSession?: SessionData<TUser>;
}

const DEFAULT_EXPIRY_SKEW_MS = 30_000;

function isAuthenticatedStatus(status: SessionStatus): boolean {
  return (
    status === 'authenticated' ||
    status === 'expiring' ||
    status === 'refreshing'
  );
}

function createSnapshot<TUser>(
  status: SessionStatus,
  lastActivityAt: number,
  data: SessionData<TUser>,
  reason?: string,
  lastLogoutReason?: LogoutReason,
): SessionSnapshot<TUser> {
  const snapshot: SessionSnapshot<TUser> = {
    status,
    isAuthenticated: isAuthenticatedStatus(status),
    lastActivityAt,
    ...(data.accessToken !== undefined ? { accessToken: data.accessToken } : {}),
    ...(data.expiresAt !== undefined ? { expiresAt: data.expiresAt } : {}),
    ...(data.user !== undefined ? { user: data.user } : {}),
    ...(reason !== undefined ? { reason } : {}),
    ...(lastLogoutReason !== undefined ? { lastLogoutReason } : {}),
  };
  return Object.freeze(snapshot);
}

export class SessionStateMachine<TUser = Record<string, unknown>> {
  private readonly expirySkewMs: number;
  private readonly idleTimeoutMs: number | undefined;
  private readonly now: () => number;
  private readonly listeners = new Set<SessionListener<TUser>>();

  private status: SessionStatus = 'anonymous';
  private data: SessionData<TUser> = {};
  private lastActivityAt: number;
  private reason: string | undefined;
  private lastLogoutReason: LogoutReason | undefined;
  private cachedSnapshot: SessionSnapshot<TUser>;

  constructor(options: SessionStateMachineOptions<TUser> = {}) {
    this.expirySkewMs = Math.max(0, options.expirySkewMs ?? DEFAULT_EXPIRY_SKEW_MS);
    this.idleTimeoutMs =
      options.idleTimeoutMs !== undefined && options.idleTimeoutMs > 0
        ? options.idleTimeoutMs
        : undefined;
    this.now = options.now ?? (() => Date.now());
    this.lastActivityAt = this.now();

    if (options.initialSession) {
      this.applySessionData(options.initialSession, this.lastActivityAt);
    }

    this.cachedSnapshot = createSnapshot(
      this.status,
      this.lastActivityAt,
      this.data,
      this.reason,
      this.lastLogoutReason,
    );
  }

  /**
   * Returns the latest frozen snapshot. Re-evaluates time-based transitions
   * lazily without invoking listeners when `evaluateTime` is true.
   */
  getSnapshot(evaluateTime = true): SessionSnapshot<TUser> {
    if (evaluateTime) {
      this.evaluate(this.now(), false);
    }
    return this.cachedSnapshot;
  }

  subscribe(listener: SessionListener<TUser>): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  setSession(session: SessionData<TUser>): SessionSnapshot<TUser> {
    const currentTime = this.now();
    this.lastActivityAt = currentTime;
    this.reason = undefined;
    this.applySessionData(session, currentTime);
    return this.commitAndNotify();
  }

  beginRefresh(): SessionSnapshot<TUser> {
    if (this.status === 'refreshing') {
      return this.cachedSnapshot;
    }
    this.status = 'refreshing';
    this.reason = undefined;
    return this.commitAndNotify();
  }

  failRefresh(reason = 'refresh_failed'): SessionSnapshot<TUser> {
    this.status = 'expired';
    this.data = {};
    this.reason = reason;
    return this.commitAndNotify();
  }

  expire(reason = 'token_expired'): SessionSnapshot<TUser> {
    if (this.status === 'expired' && this.reason === reason) {
      return this.cachedSnapshot;
    }
    this.status = 'expired';
    this.data = {};
    this.reason = reason;
    return this.commitAndNotify();
  }

  logout(reason: LogoutReason = 'user'): SessionSnapshot<TUser> {
    if (
      this.status === 'anonymous' &&
      this.reason === reason &&
      this.lastLogoutReason === reason
    ) {
      return this.cachedSnapshot;
    }
    this.status = 'anonymous';
    this.data = {};
    this.reason = reason;
    this.lastLogoutReason = reason;
    return this.commitAndNotify();
  }

  /**
   * Records user activity. Evaluates idle/token expiry first so an already
   * expired session cannot be revived by a late `touch()`.
   */
  touch(): SessionSnapshot<TUser> {
    const currentTime = this.now();
    this.evaluate(currentTime);

    if (this.status === 'anonymous' || this.status === 'expired') {
      return this.cachedSnapshot;
    }

    if (this.lastActivityAt === currentTime) {
      return this.cachedSnapshot;
    }

    this.lastActivityAt = currentTime;
    return this.commitAndNotify();
  }

  /**
   * Applies an activity timestamp received from a peer tab heartbeat.
   * Never revives an already `anonymous` or `expired` session and never moves
   * `lastActivityAt` backwards.
   */
  syncActivity(activityAtMs: number): SessionSnapshot<TUser> {
    if (!Number.isFinite(activityAtMs)) {
      return this.cachedSnapshot;
    }
    if (this.status === 'anonymous' || this.status === 'expired') {
      return this.cachedSnapshot;
    }

    if (activityAtMs > this.lastActivityAt) {
      this.lastActivityAt = activityAtMs;
    }

    this.evaluate(this.now());
    return this.commitAndNotify();
  }

  /**
   * Evaluates expiry skew, token expiration, and idle timeout at `atMs`.
   */
  evaluate(atMs: number = this.now(), notify = true): SessionSnapshot<TUser> {
    if (this.status === 'anonymous' || this.status === 'expired') {
      return this.cachedSnapshot;
    }

    if (
      this.idleTimeoutMs !== undefined &&
      atMs - this.lastActivityAt >= this.idleTimeoutMs
    ) {
      this.status = 'expired';
      this.data = {};
      this.reason = 'idle_timeout';
      return this.commitAndNotify(notify);
    }

    if (this.status === 'refreshing') {
      return this.cachedSnapshot;
    }

    const nextStatus = this.computeTimeStatus(this.data.expiresAt, atMs);
    if (nextStatus === 'expired') {
      this.status = 'expired';
      this.data = {};
      this.reason = 'token_expired';
      return this.commitAndNotify(notify);
    }

    if (nextStatus !== this.status) {
      this.status = nextStatus;
      return this.commitAndNotify(notify);
    }

    return this.cachedSnapshot;
  }

  private applySessionData(session: SessionData<TUser>, atMs: number): void {
    this.data = {
      ...(session.accessToken !== undefined
        ? { accessToken: session.accessToken }
        : {}),
      ...(session.expiresAt !== undefined
        ? { expiresAt: session.expiresAt }
        : {}),
      ...(session.user !== undefined ? { user: session.user } : {}),
    };

    const nextStatus = this.computeTimeStatus(this.data.expiresAt, atMs);
    this.status = nextStatus;
    if (nextStatus === 'expired') {
      this.data = {};
      this.reason = 'token_expired';
    }
  }

  private computeTimeStatus(
    expiresAt: number | undefined,
    atMs: number,
  ): 'authenticated' | 'expiring' | 'expired' {
    if (expiresAt === undefined) {
      return 'authenticated';
    }
    if (atMs >= expiresAt) {
      return 'expired';
    }
    if (atMs >= expiresAt - this.expirySkewMs) {
      return 'expiring';
    }
    return 'authenticated';
  }

  private commitAndNotify(notify = true): SessionSnapshot<TUser> {
    const nextSnapshot = createSnapshot(
      this.status,
      this.lastActivityAt,
      this.data,
      this.reason,
      this.lastLogoutReason,
    );

    const prev = this.cachedSnapshot;
    const changed =
      prev.status !== nextSnapshot.status ||
      prev.accessToken !== nextSnapshot.accessToken ||
      prev.expiresAt !== nextSnapshot.expiresAt ||
      prev.user !== nextSnapshot.user ||
      prev.lastActivityAt !== nextSnapshot.lastActivityAt ||
      prev.reason !== nextSnapshot.reason ||
      prev.lastLogoutReason !== nextSnapshot.lastLogoutReason;

    if (!changed) {
      return prev;
    }

    this.cachedSnapshot = nextSnapshot;
    if (notify) {
      for (const listener of [...this.listeners]) {
        listener(nextSnapshot);
      }
    }
    return nextSnapshot;
  }
}

export function createSessionStateMachine<TUser = Record<string, unknown>>(
  options?: SessionStateMachineOptions<TUser>,
): SessionStateMachine<TUser> {
  return new SessionStateMachine<TUser>(options);
}
