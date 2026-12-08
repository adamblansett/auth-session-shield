# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately via GitHub Security Advisories on [`adamblansett/auth-session-shield`](https://github.com/adamblansett/auth-session-shield/security/advisories/new) or contact the maintainer directly. Please include:

- A clear description of the issue and affected version(s)
- Minimal reproduction steps or a failing test case
- Potential impact and any suggested remediation

We will acknowledge receipt and work toward a coordinated fix and release.

## Security Model & Important Caveats

- **Client-side JWT decoding is not verification**: `decodeJwtClaims`, `getJwtExpiresAtMs`, and `isJwtExpired` parse base64url payloads strictly for UX scheduling (such as deriving `expiresAt` or deciding when to proactively refresh). They do **not** verify JWT cryptographic signatures, issuers, or audiences. All authentication and authorization decisions **must** be enforced on your backend.
- **Token storage posture**: Prefer memory-only storage for short-lived access tokens and `HttpOnly`, `Secure`, `SameSite` cookies for refresh tokens. Use `auditClientAuthSurface()` in CI or application startup to catch accidental `localStorage` / `sessionStorage` drift, missing CSRF configuration, or non-HTTPS production endpoints.
- **BroadcastChannel trust boundary**: `BroadcastChannel` messages are scoped to the same origin and must never carry long-lived secrets beyond what the origin already holds in active session memory.
