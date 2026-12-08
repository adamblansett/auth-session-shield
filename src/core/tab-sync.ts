import type { LogoutReason, SessionData } from './state-machine.js';

export type TabSyncMessage<TUser = Record<string, unknown>> =
  | {
      type: 'SESSION_UPDATED';
      senderId: string;
      timestamp: number;
      session: SessionData<TUser>;
    }
  | {
      type: 'LOGOUT';
      senderId: string;
      timestamp: number;
      reason?: LogoutReason;
    }
  | {
      type: 'EXPIRED';
      senderId: string;
      timestamp: number;
      reason?: string;
    }
  | {
      type: 'ACTIVITY';
      senderId: string;
      timestamp: number;
      lastActivityAt: number;
    }
  | {
      type: 'REFRESH_CLAIM';
      senderId: string;
      timestamp: number;
      requestId: string;
      leaseMs: number;
    }
  | {
      type: 'REFRESH_RESULT';
      senderId: string;
      timestamp: number;
      requestId: string;
      ok: boolean;
      session?: SessionData<TUser>;
      error?: string;
    };

export type TabSyncHandler<TUser = Record<string, unknown>> = (
  message: TabSyncMessage<TUser>,
) => void;

export interface TabSyncTransport<TUser = Record<string, unknown>> {
  send(message: TabSyncMessage<TUser>): void;
  subscribe(handler: TabSyncHandler<TUser>): () => void;
  close?(): void;
}

export interface RefreshClaim {
  senderId: string;
  timestamp: number;
  requestId: string;
  leaseMs: number;
}

/**
 * Deterministic ordering for concurrent cross-tab refresh claims.
 * Returns < 0 if `a` wins leadership over `b`.
 */
export function compareRefreshClaims(a: RefreshClaim, b: RefreshClaim): number {
  if (a.timestamp !== b.timestamp) {
    return a.timestamp - b.timestamp;
  }
  if (a.senderId !== b.senderId) {
    return a.senderId < b.senderId ? -1 : 1;
  }
  if (a.requestId !== b.requestId) {
    return a.requestId < b.requestId ? -1 : 1;
  }
  return 0;
}

interface MemoryEndpoint<TUser> {
  readonly id: string;
  readonly handlers: Set<TabSyncHandler<TUser>>;
  closed: boolean;
}

/**
 * Deterministic in-memory bus modeling cross-tab BroadcastChannel semantics
 * for unit and integration tests without browser dependencies.
 */
export class MemoryTabSyncBus<TUser = Record<string, unknown>> {
  private readonly endpoints = new Set<MemoryEndpoint<TUser>>();
  private counter = 0;

  createTransport(endpointId?: string): TabSyncTransport<TUser> {
    this.counter += 1;
    const id = endpointId ?? `mem-tab-${this.counter}`;
    const endpoint: MemoryEndpoint<TUser> = {
      id,
      handlers: new Set(),
      closed: false,
    };
    this.endpoints.add(endpoint);

    return {
      send: (message) => {
        if (endpoint.closed) {
          return;
        }
        for (const peer of [...this.endpoints]) {
          if (peer === endpoint || peer.closed) {
            continue;
          }
          for (const handler of [...peer.handlers]) {
            handler(message);
          }
        }
      },
      subscribe: (handler) => {
        if (endpoint.closed) {
          return () => {};
        }
        endpoint.handlers.add(handler);
        return () => {
          endpoint.handlers.delete(handler);
        };
      },
      close: () => {
        endpoint.closed = true;
        endpoint.handlers.clear();
        this.endpoints.delete(endpoint);
      },
    };
  }

  getActiveEndpointCount(): number {
    return this.endpoints.size;
  }

  clear(): void {
    for (const endpoint of [...this.endpoints]) {
      endpoint.closed = true;
      endpoint.handlers.clear();
    }
    this.endpoints.clear();
  }
}

export interface BroadcastChannelTabSyncOptions {
  channelName?: string;
}

const DEFAULT_CHANNEL_NAME = 'auth-session-shield';

function isValidTabSyncMessage<TUser>(
  value: unknown,
): value is TabSyncMessage<TUser> {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate['type'] === 'string' &&
    typeof candidate['senderId'] === 'string' &&
    typeof candidate['timestamp'] === 'number'
  );
}

/**
 * Browser-safe BroadcastChannel transport. Falls back to a no-op transport in
 * SSR / Node / restricted environments where BroadcastChannel is unavailable.
 */
export class BroadcastChannelTabSync<TUser = Record<string, unknown>>
  implements TabSyncTransport<TUser>
{
  readonly channelName: string;
  readonly isSupported: boolean;

  private readonly channel: BroadcastChannel | undefined;
  private readonly handlers = new Set<TabSyncHandler<TUser>>();
  private closed = false;

  constructor(options: BroadcastChannelTabSyncOptions = {}) {
    this.channelName = options.channelName ?? DEFAULT_CHANNEL_NAME;
    this.isSupported = typeof BroadcastChannel === 'function';

    if (this.isSupported) {
      this.channel = new BroadcastChannel(this.channelName);
      this.channel.onmessage = (event: MessageEvent<unknown>) => {
        if (this.closed || !isValidTabSyncMessage<TUser>(event.data)) {
          return;
        }
        for (const handler of [...this.handlers]) {
          handler(event.data);
        }
      };
    }
  }

  send(message: TabSyncMessage<TUser>): void {
    if (this.closed || !this.channel) {
      return;
    }
    this.channel.postMessage(message);
  }

  subscribe(handler: TabSyncHandler<TUser>): () => void {
    if (this.closed) {
      return () => {};
    }
    this.handlers.add(handler);
    return () => {
      this.handlers.delete(handler);
    };
  }

  close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.handlers.clear();
    this.channel?.close();
  }
}
