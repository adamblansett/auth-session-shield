# `@adamblansett/auth-session-shield`

Zero-dependency client-side authentication session shield: deterministic session state machine, single-flight in-tab & cross-tab refresh deduplication, automatic `Authorization` + CSRF header attachment with 401 retry-once recovery, client auth surface security auditing, and first-class adapters for **React**, **Vue 3**, and **Angular**.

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
  tabSync: true,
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
| `createSessionStateMachine` / `SessionStateMachine` | Pure state machine tracking `anonymous`, `authenticated`, `expiring`, `refreshing`, and `expired` states, expiry skew, and idle timeouts. |
| `createAuthSessionShield` | Orchestrates state transitions, single-flight in-tab & cross-tab refresh leadership, `fetchWithSession` (Authorization + CSRF + single 401 retry), `touch()`, and `logout()`. |
| `MemoryTabSyncBus` / `BroadcastChannelTabSync` | Deterministic in-memory bus for multi-tab tests and browser-safe `BroadcastChannel` transport with SSR fallback. |
| `auditClientAuthSurface` | Audits token storage, CSRF protection, cookie `Secure`/`SameSite`/`HttpOnly` attributes, production HTTPS endpoints, and token TTLs. |

---

## Related Projects

- [`auth-session-hardener-check`](https://github.com/adamblansett/auth-session-hardener-check) — CLI/CI checks for server-side session & cookie hardening.
- [`laravel-auth-surface-check`](https://github.com/adamblansett/laravel-auth-surface-check) — Laravel authentication & authorization surface analyzer.

---

## License

MIT © 2026 [Adam Blansett](https://github.com/adamblansett)
