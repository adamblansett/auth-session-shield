import { describe, expect, it } from 'vitest';
import { auditClientAuthSurface } from '../src/index.js';

describe('auditClientAuthSurface', () => {
  it('passes with score 100 for a hardened production configuration', () => {
    const report = auditClientAuthSurface({
      environment: 'production',
      sessionTransport: 'cookie',
      accessTokenStorage: 'memory',
      refreshTokenStorage: 'httpOnly_cookie',
      csrfProtection: {
        enabled: true,
        strategy: 'double_submit',
        headerName: 'X-CSRF-Token',
      },
      cookieAttributes: {
        secure: true,
        httpOnly: true,
        sameSite: 'Lax',
      },
      endpoints: {
        apiBaseUrl: 'https://api.divinari.app',
        loginUrl: 'https://api.divinari.app/auth/login',
        refreshUrl: 'https://api.divinari.app/auth/refresh',
        logoutUrl: 'https://api.divinari.app/auth/logout',
      },
      accessTokenTtlSeconds: 600,
      refreshTokenTtlSeconds: 14 * 24 * 3600,
    });

    expect(report.ok).toBe(true);
    expect(report.score).toBe(100);
    expect(report.findings).toHaveLength(0);
  });

  it('flags localStorage/sessionStorage token storage and missing CSRF on cookie sessions', () => {
    const report = auditClientAuthSurface({
      environment: 'production',
      sessionTransport: 'cookie',
      accessTokenStorage: 'localStorage',
      refreshTokenStorage: 'localStorage',
      csrfProtection: false,
    });

    const rules = report.findings.map((f) => f.rule);
    expect(report.ok).toBe(false);
    expect(rules).toContain('UNSAFE_REFRESH_TOKEN_STORAGE');
    expect(rules).toContain('UNSAFE_ACCESS_TOKEN_STORAGE');
    expect(rules).toContain('MISSING_CSRF_PROTECTION');
    expect(report.summary.critical).toBeGreaterThanOrEqual(2);
  });

  it('flags sessionStorage for refresh tokens and missing Secure/SameSite/HttpOnly cookie flags', () => {
    const report = auditClientAuthSurface({
      environment: 'production',
      sessionTransport: 'cookie',
      refreshTokenStorage: 'sessionStorage',
      csrfProtection: true,
      cookieAttributes: {
        secure: false,
        httpOnly: false,
      },
    });

    const rules = report.findings.map((f) => f.rule);
    expect(rules).toContain('UNSAFE_REFRESH_TOKEN_STORAGE');
    expect(rules).toContain('MISSING_COOKIE_SECURE');
    expect(rules).toContain('MISSING_COOKIE_SAMESITE');
    expect(rules).toContain('MISSING_COOKIE_HTTPONLY');
  });

  it('flags SameSite=None without Secure', () => {
    const report = auditClientAuthSurface({
      environment: 'production',
      sessionTransport: 'cookie',
      csrfProtection: true,
      cookieAttributes: {
        secure: false,
        httpOnly: true,
        sameSite: 'None',
      },
    });

    const rules = report.findings.map((f) => f.rule);
    expect(rules).toContain('SAMESITE_NONE_WITHOUT_SECURE');
  });

  it('flags non-HTTPS endpoints in production and excessive token TTLs', () => {
    const report = auditClientAuthSurface({
      environment: 'production',
      sessionTransport: 'bearer',
      accessTokenStorage: 'memory',
      refreshTokenStorage: 'none',
      endpoints: {
        apiBaseUrl: 'http://api.insecure.example',
        refreshUrl: 'https://api.secure.example/refresh',
      },
      accessTokenTtlSeconds: 7200,
      refreshTokenTtlSeconds: 120 * 24 * 3600,
    });

    const rules = report.findings.map((f) => f.rule);
    expect(report.ok).toBe(false);
    expect(rules).toContain('INSECURE_HTTP_ENDPOINT');
    expect(rules).toContain('EXCESSIVE_ACCESS_TOKEN_TTL');
    expect(rules).toContain('EXCESSIVE_REFRESH_TOKEN_TTL');
  });
});
