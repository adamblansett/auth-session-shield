# `@adamblansett/auth-session-shield`

Zero-dependency client-side authentication session shield: deterministic session state machine, single-flight in-tab & cross-tab refresh deduplication, automatic `Authorization` + CSRF header attachment with 401 retry-once recovery, client auth surface security auditing, and first-class adapters for **React**, **Vue 3**, and **Angular**.

> **Important Auth Session Disclaimer (No Security Warranty):**
> `auth-session-shield` is an open-source client authentication session library provided **"as is"**, without warranty of any kind, under the MIT License. It **does not guarantee protection against all authentication or session vulnerabilities** or regulatory compliance; independently review token storage, refresh flows, and server-side controls in staging before production deployment.
> **AI & Automated Output Notice:** AI models and automated tools can make mistakes—outputs may be inaccurate, incomplete, outdated, or hallucinated and do not constitute financial, investment, accounting, tax, legal, or other professional advice. Always verify results independently with a qualified professional before acting or relying on them.
> **No Liability (Use at Your Own Risk):** Neither the author nor any contributors shall be held liable for any direct, indirect, incidental, consequential, financial, or other damages, losses, penalties, or decisions arising from the use of or reliance on this software or its outputs.

## Why `@adamblansett/auth-session-shield`?

Client apps routinely suffer from subtle session bugs and security regressions:

- **Refresh storms**: 10 concurrent API calls hit `401` simultaneously and fire 10 refresh token rotations, revoking the user's session on the second request.
- **Cross-tab race conditions**: multiple open browser tabs refresh independently, invalidating each other's rotating refresh tokens or leaving logged-out tabs active.
- **Silent auth surface drift**: refresh tokens accidentally land in `localStorage`, cookie sessions omit CSRF protection or `Secure`/`SameSite`, or production endpoints slip to `http://`.

`@adamblansett/auth-session-shield` solves all three with **zero runtime dependencies**.

---

## Installation

```bash
npm install @adamblansett/auth-session-shield
```

Optional peer dependencies (only install the framework you use):

- `react >=18.0.0` (`@adamblansett/auth-session-shield/react`)
- `vue >=3.3.0` (`@adamblansett/auth-session-shield/vue`)
- `@angular/core >=17.0.0` (`@adamblansett/auth-session-shield/angular`)

---

## 60-Second Quickstart

```ts
import {
  auditClientAuthSurface,
  createAuthSessionShield,
} from '@adamblansett/auth-session-shield';

// 1. Audit your client auth posture in CI or at startup
const audit = auditClientAuthSurface({
  environment: 'production',
  sessionTransport: 'cookie',
  accessTokenStorage: 'memory',
  refreshTokenStorage: 'httpOnly_cookie',
  csrfProtection: { enabled: true, strategy: 'double_submit' },
  cookieAttributes: { secure: true, httpOnly: true, sameSite: 'Lax' },
  endpoints: {
    apiBaseUrl: 'https://api.example.com',
    refreshUrl: 'https://api.example.com/auth/refresh',
  },
  accessTokenTtlSeconds: 600,
});

if (!audit.ok) {
  console.warn('Auth surface findings:', audit.findings);
}

// 2. Create a single-flight, cross-tab-coordinated session shield
export const shield = createAuthSessionShield<{ id: string; email: string }>({
  expirySkewMs: 30_000,
  idleTimeoutMs: 15 * 60_000,
  autoExtractJwtExpiry: true,
  tabSync: true,
  activityHeartbeatThrottleMs: 5_000,
  csrfToken: () => document.cookie.match(/XSRF-TOKEN=([^;]+)/)?.[1],
  refreshSession: async () => {
    const res = await fetch('https://api.example.com/auth/refresh', {
      method: 'POST',
      credentials: 'include',
    });
    if (!res.ok) {
      throw new Error(`Refresh failed (${res.status})`);
    }
    return res.json();
  },
});

// 3. Make authenticated requests — concurrent 401s share ONE refresh
const profileRes = await shield.fetchWithSession('https://api.example.com/me');
```

---

## Safe JWT Parsing & Auto-Expiry

Inspect JWT claims safely in both browser and Node runtimes without throwing on malformed tokens:

```ts
import {
  decodeJwtClaims,
  getJwtExpiresAtMs,
  isJwtExpired,
} from '@adamblansett/auth-session-shield';

const claims = decodeJwtClaims(accessToken); // Record<string, unknown> | null
const expiresAtMs = getJwtExpiresAtMs(accessToken); // number (ms) | null
const expired = isJwtExpired(accessToken, 30_000); // true if expired within 30s skew or malformed
```

When `autoExtractJwtExpiry: true` is passed to `createAuthSessionShield`, `initialSession`, `setSession({ accessToken })`, and `refreshSession()` results automatically derive `expiresAt` from the JWT's `exp` claim whenever `expiresAt` is omitted.

> **Security note:** Client-side JWT parsing does not verify cryptographic signatures. Always verify tokens on the server.

---

## Cross-Tab Activity Heartbeat & Structured Logout

When `tabSync` is enabled:

- Calling `shield.touch()` or `shield.fetchWithSession(...)` broadcasts an `ACTIVITY` heartbeat across tabs (optionally throttled via `activityHeartbeatThrottleMs`, with optional periodic `heartbeatIntervalMs`), keeping peer tabs' `lastActivityAt` synchronized so active users are not prematurely timed out in background tabs.
- Calling `shield.logout(reason)` with a structured reason (`'user' | 'idle' | 'revoked' | 'expired'`, defaulting to `'user'`) propagates the logout across tabs, invokes peer `onLogout(reason)` callbacks, and exposes `lastLogoutReason` on `SessionSnapshot`.

See [`examples/session-shield.ts`](./examples/session-shield.ts) for a complete runnable walkthrough.

---

## Framework Examples (Side-by-Side)

### React (`@adamblansett/auth-session-shield/react`)

```tsx
import { AuthSessionProvider, useAuthSession } from '@adamblansett/auth-session-shield/react';
import { shield } from './auth-shield';

function UserStatus() {
  const { status, user, logout } = useAuthSession<{ id: string; email: string }>();

  if (status !== 'authenticated') {
    return <span>Signed out ({status})</span>;
  }

  return (
    <div>
      <span>{user?.email}</span>
      <button onClick={() => void logout()}>Sign out</button>
    </div>
  );
}

export function App() {
  return (
    <AuthSessionProvider shield={shield}>
      <UserStatus />
    </AuthSessionProvider>
  );
}
```

### Vue 3 (`@adamblansett/auth-session-shield/vue`)

```ts
// App.vue (setup)
import { provideAuthSession } from '@adamblansett/auth-session-shield/vue';
import { shield } from './auth-shield';

provideAuthSession(shield);
```

```ts
// UserStatus.vue (setup)
import { useAuthSession } from '@adamblansett/auth-session-shield/vue';

const { status, isAuthenticated, user, logout } = useAuthSession<{
  id: string;
  email: string;
}>();
```

### Angular (`@adamblansett/auth-session-shield/angular`)

```ts
// app.config.ts
import { ApplicationConfig } from '@angular/core';
import { provideAuthSession } from '@adamblansett/auth-session-shield/angular';
import { shield } from './auth-shield';

export const appConfig: ApplicationConfig = {
  providers: [provideAuthSession(shield)],
};
```

```ts
// user-status.component.ts
import { Component } from '@angular/core';
import { createAuthSessionSignals } from '@adamblansett/auth-session-shield/angular';

@Component({
  selector: 'app-user-status',
  template: `
    @if (session.isAuthenticated()) {
      <span>{{ session.user()?.email }}</span>
      <button (click)="session.logout()">Sign out</button>
    }
  `,
})
export class UserStatusComponent {
  readonly session = createAuthSessionSignals<{ id: string; email: string }>();
}
```

---

## Core API Overview

| Export | Description |
| --- | --- |
| `createSessionStateMachine` / `SessionStateMachine` | Pure state machine tracking `anonymous`, `authenticated`, `expiring`, `refreshing`, and `expired` states, expiry skew, idle timeouts, `syncActivity`, and `lastLogoutReason`. |
| `createAuthSessionShield` | Orchestrates state transitions, `autoExtractJwtExpiry`, single-flight in-tab & cross-tab refresh leadership, `fetchWithSession` (Authorization + CSRF + single 401 retry), cross-tab `touch()` heartbeat, and structured `logout(reason)`. |
| `decodeJwtClaims` / `getJwtExpiresAtMs` / `isJwtExpired` | Safe client-side base64url JWT payload and `exp` parser for Node & browsers (never throws on malformed tokens). |
| `MemoryTabSyncBus` / `BroadcastChannelTabSync` | Deterministic in-memory bus for multi-tab tests and browser-safe `BroadcastChannel` transport with SSR fallback. |
| `auditClientAuthSurface` | Audits token storage, CSRF protection, cookie `Secure`/`SameSite`/`HttpOnly` attributes, production HTTPS endpoints, and token TTLs. |

---

## Related Projects

- [`auth-session-hardener-check`](https://github.com/adamblansett/auth-session-hardener-check) — CLI/CI checks for server-side session & cookie hardening.
- [`laravel-auth-surface-check`](https://github.com/adamblansett/laravel-auth-surface-check) — Laravel authentication & authorization surface analyzer.

---

## License

MIT © 2026 [Adam Blansett](https://github.com/adamblansett)
