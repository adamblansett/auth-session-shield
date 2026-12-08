# Changelog

All notable changes to `@adamblansett/auth-session-shield` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-08

### Added

- **Core session state machine** (`SessionStateMachine`, `createSessionStateMachine`): deterministic transitions across `anonymous`, `authenticated`, `expiring`, `refreshing`, and `expired` with expiry skew and idle timeout support.
- **Single-flight & cross-tab refresh deduplication** (`createAuthSessionShield`): deduplicates concurrent in-tab `401` / proactive refreshes and elects a single leader tab across open browser tabs.
- **Fetch wrapper** (`fetchWithSession`): automatically attaches `Authorization` and CSRF headers (`POST`, `PUT`, `PATCH`, `DELETE` or configurable methods) with single-flight retry-once on `401`.
- **Safe client-side JWT parser** (`decodeJwtClaims`, `getJwtExpiresAtMs`, `isJwtExpired`): base64url + UTF-8 decoding in Node and browsers without throwing on malformed tokens, plus `autoExtractJwtExpiry` option in `createAuthSessionShield`.
- **Cross-tab activity heartbeat & structured logout**: `ACTIVITY` heartbeat propagation on `touch()` / `fetchWithSession()` (with optional `activityHeartbeatThrottleMs` and `heartbeatIntervalMs`) and structured `logout(reason?: 'user' | 'idle' | 'revoked' | 'expired')` propagation exposing `lastLogoutReason` on `SessionSnapshot`.
- **Tab sync transports**: `BroadcastChannelTabSync` (with SSR/Node fallback) and `MemoryTabSyncBus` for deterministic multi-tab testing.
- **Client auth surface audit** (`auditClientAuthSurface`): checks token storage, CSRF protection, cookie flags (`Secure`, `HttpOnly`, `SameSite`), HTTPS endpoints, and token TTLs.
- **Framework adapters**: subpath exports for React (`@adamblansett/auth-session-shield/react`), Vue 3 (`@adamblansett/auth-session-shield/vue`), and Angular (`@adamblansett/auth-session-shield/angular`).
- **Documentation & examples**: runnable walkthrough in `examples/session-shield.ts`.
