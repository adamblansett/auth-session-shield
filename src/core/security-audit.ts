export type AuditSeverity = 'critical' | 'high' | 'medium' | 'low';

export type TokenStorageKind =
  | 'memory'
  | 'httpOnly_cookie'
  | 'sessionStorage'
  | 'localStorage'
  | 'none';

export interface CookieAttributesConfig {
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: 'Strict' | 'Lax' | 'None' | 'strict' | 'lax' | 'none';
}

export interface CsrfProtectionConfig {
  enabled: boolean;
  strategy?: 'double_submit' | 'synchronizer_token' | 'custom_header' | 'none';
  headerName?: string;
}

export interface AuthEndpointsConfig {
  apiBaseUrl?: string;
  loginUrl?: string;
  refreshUrl?: string;
  logoutUrl?: string;
}

export interface ClientAuthSurfaceConfig {
  environment?: 'production' | 'staging' | 'development';
  sessionTransport?: 'cookie' | 'bearer' | 'hybrid';
  accessTokenStorage?: Exclude<TokenStorageKind, 'none'>;
  refreshTokenStorage?: TokenStorageKind;
  csrfProtection?: boolean | CsrfProtectionConfig;
  cookieAttributes?: CookieAttributesConfig;
  endpoints?: AuthEndpointsConfig | string[];
  accessTokenTtlSeconds?: number;
  refreshTokenTtlSeconds?: number;
  idleTimeoutSeconds?: number;
  /** Override access token TTL threshold in seconds. Default: 900 (15 minutes). */
  maxAccessTokenTtlSeconds?: number;
  /** Override refresh token TTL threshold in seconds. Default: 2_592_000 (30 days). */
  maxRefreshTokenTtlSeconds?: number;
}

export interface AuthAuditFinding {
  id: string;
  rule: string;
  severity: AuditSeverity;
  message: string;
  recommendation: string;
  field?: string;
}

export interface AuthSurfaceAuditSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface AuthSurfaceAuditReport {
  ok: boolean;
  score: number;
  findings: AuthAuditFinding[];
  summary: AuthSurfaceAuditSummary;
}

const DEFAULT_MAX_ACCESS_TTL_SECONDS = 900;
const DEFAULT_MAX_REFRESH_TTL_SECONDS = 30 * 24 * 3600;
const SEVERITY_PENALTY: Record<AuditSeverity, number> = {
  critical: 30,
  high: 20,
  medium: 10,
  low: 5,
};

function collectEndpointEntries(
  endpoints: ClientAuthSurfaceConfig['endpoints'],
): Array<{ field: string; url: string }> {
  if (!endpoints) {
    return [];
  }
  if (Array.isArray(endpoints)) {
    return endpoints.map((url, idx) => ({
      field: `endpoints[${idx}]`,
      url,
    }));
  }
  const entries: Array<{ field: string; url: string }> = [];
  const pairs: Array<[keyof AuthEndpointsConfig, string | undefined]> = [
    ['apiBaseUrl', endpoints.apiBaseUrl],
    ['loginUrl', endpoints.loginUrl],
    ['refreshUrl', endpoints.refreshUrl],
    ['logoutUrl', endpoints.logoutUrl],
  ];
  for (const [key, url] of pairs) {
    if (url !== undefined && url.length > 0) {
      entries.push({ field: `endpoints.${key}`, url });
    }
  }
  return entries;
}

function isCsrfEnabled(
  csrfProtection: ClientAuthSurfaceConfig['csrfProtection'],
): boolean {
  if (typeof csrfProtection === 'boolean') {
    return csrfProtection;
  }
  if (!csrfProtection) {
    return false;
  }
  return csrfProtection.enabled && csrfProtection.strategy !== 'none';
}

export function auditClientAuthSurface(
  config: ClientAuthSurfaceConfig,
): AuthSurfaceAuditReport {
  const findings: AuthAuditFinding[] = [];
  const environment = config.environment ?? 'production';
  const maxAccessTtl =
    config.maxAccessTokenTtlSeconds ?? DEFAULT_MAX_ACCESS_TTL_SECONDS;
  const maxRefreshTtl =
    config.maxRefreshTokenTtlSeconds ?? DEFAULT_MAX_REFRESH_TTL_SECONDS;

  if (config.refreshTokenStorage === 'localStorage') {
    findings.push({
      id: 'refresh-storage-localstorage',
      rule: 'UNSAFE_REFRESH_TOKEN_STORAGE',
      severity: 'critical',
      field: 'refreshTokenStorage',
      message:
        'Refresh tokens stored in localStorage can be exfiltrated by any XSS payload and persist indefinitely.',
      recommendation:
        'Store refresh tokens in an HttpOnly, Secure, SameSite cookie via your BFF/auth backend.',
    });
  } else if (config.refreshTokenStorage === 'sessionStorage') {
    findings.push({
      id: 'refresh-storage-sessionstorage',
      rule: 'UNSAFE_REFRESH_TOKEN_STORAGE',
      severity: 'high',
      field: 'refreshTokenStorage',
      message:
        'Refresh tokens stored in sessionStorage remain readable by JavaScript in the same origin (XSS exposure).',
      recommendation:
        'Move refresh tokens to an HttpOnly, Secure cookie rather than Web Storage.',
    });
  }

  if (config.accessTokenStorage === 'localStorage') {
    findings.push({
      id: 'access-storage-localstorage',
      rule: 'UNSAFE_ACCESS_TOKEN_STORAGE',
      severity: 'high',
      field: 'accessTokenStorage',
      message:
        'Access tokens stored in localStorage are accessible to any script running on the origin.',
      recommendation:
        'Keep short-lived access tokens in memory or use an HttpOnly cookie-backed BFF.',
    });
  } else if (config.accessTokenStorage === 'sessionStorage') {
    findings.push({
      id: 'access-storage-sessionstorage',
      rule: 'UNSAFE_ACCESS_TOKEN_STORAGE',
      severity: 'medium',
      field: 'accessTokenStorage',
      message:
        'Access tokens stored in sessionStorage are readable by injected scripts on the origin.',
      recommendation:
        'Prefer in-memory token storage combined with silent refresh or HttpOnly session cookies.',
    });
  }

  const usesCookies =
    config.sessionTransport === 'cookie' ||
    config.sessionTransport === 'hybrid' ||
    config.refreshTokenStorage === 'httpOnly_cookie' ||
    config.accessTokenStorage === 'httpOnly_cookie' ||
    config.cookieAttributes !== undefined;

  if (usesCookies && !isCsrfEnabled(config.csrfProtection)) {
    findings.push({
      id: 'missing-csrf-protection',
      rule: 'MISSING_CSRF_PROTECTION',
      severity: 'critical',
      field: 'csrfProtection',
      message:
        'Cookie-backed authentication is configured without CSRF protection.',
      recommendation:
        'Enable CSRF protection (synchronizer token, double-submit cookie, or verified custom header) on all state-changing routes.',
    });
  }

  if (config.cookieAttributes) {
    const { secure, httpOnly, sameSite } = config.cookieAttributes;

    if (secure !== true) {
      findings.push({
        id: 'missing-cookie-secure',
        rule: 'MISSING_COOKIE_SECURE',
        severity: environment === 'production' ? 'critical' : 'high',
        field: 'cookieAttributes.secure',
        message:
          'Auth cookies are missing the Secure attribute and may be transmitted over plaintext HTTP.',
        recommendation: 'Set `Secure` on all authentication and session cookies.',
      });
    }

    if (!sameSite) {
      findings.push({
        id: 'missing-cookie-samesite',
        rule: 'MISSING_COOKIE_SAMESITE',
        severity: 'high',
        field: 'cookieAttributes.sameSite',
        message:
          'Auth cookies do not explicitly specify a SameSite policy.',
        recommendation:
          'Explicitly set `SameSite=Lax` or `SameSite=Strict` (or `None` only with `Secure` when cross-site is required).',
      });
    } else if (sameSite.toLowerCase() === 'none' && secure !== true) {
      findings.push({
        id: 'samesite-none-without-secure',
        rule: 'SAMESITE_NONE_WITHOUT_SECURE',
        severity: 'critical',
        field: 'cookieAttributes.sameSite',
        message:
          'SameSite=None requires Secure=true; browsers reject or downgrade insecure cross-site cookies.',
        recommendation:
          'Set `secure: true` alongside `sameSite: "None"`, or switch to `SameSite=Lax`.',
      });
    }

    if (httpOnly === false) {
      findings.push({
        id: 'missing-cookie-httponly',
        rule: 'MISSING_COOKIE_HTTPONLY',
        severity: 'high',
        field: 'cookieAttributes.httpOnly',
        message:
          'Auth cookies explicitly disable HttpOnly, exposing session credentials to `document.cookie` / XSS.',
        recommendation:
          'Set `httpOnly: true` for session and refresh cookies.',
      });
    }
  }

  if (environment === 'production') {
    for (const entry of collectEndpointEntries(config.endpoints)) {
      if (/^http:\/\//i.test(entry.url.trim())) {
        findings.push({
          id: `insecure-endpoint-${entry.field}`,
          rule: 'INSECURE_HTTP_ENDPOINT',
          severity: 'critical',
          field: entry.field,
          message: `Production auth endpoint "${entry.url}" uses plaintext HTTP instead of HTTPS.`,
          recommendation:
            'Serve all production authentication and API endpoints exclusively over HTTPS.',
        });
      }
    }
  }

  if (
    config.accessTokenTtlSeconds !== undefined &&
    config.accessTokenTtlSeconds > maxAccessTtl
  ) {
    const severity: AuditSeverity =
      config.accessTokenTtlSeconds > 3600 ? 'high' : 'medium';
    findings.push({
      id: 'excessive-access-token-ttl',
      rule: 'EXCESSIVE_ACCESS_TOKEN_TTL',
      severity,
      field: 'accessTokenTtlSeconds',
      message: `Access token TTL (${config.accessTokenTtlSeconds}s) exceeds recommended maximum (${maxAccessTtl}s).`,
      recommendation:
        'Keep access tokens short-lived (5–15 minutes) and rely on refresh rotation.',
    });
  }

  if (
    config.refreshTokenTtlSeconds !== undefined &&
    config.refreshTokenTtlSeconds > maxRefreshTtl
  ) {
    const severity: AuditSeverity =
      config.refreshTokenTtlSeconds > 90 * 24 * 3600 ? 'high' : 'medium';
    findings.push({
      id: 'excessive-refresh-token-ttl',
      rule: 'EXCESSIVE_REFRESH_TOKEN_TTL',
      severity,
      field: 'refreshTokenTtlSeconds',
      message: `Refresh token TTL (${config.refreshTokenTtlSeconds}s) exceeds recommended maximum (${maxRefreshTtl}s).`,
      recommendation:
        'Shorten refresh token lifetimes, enforce rotation on use, and pair with idle timeouts.',
    });
  }

  const summary: AuthSurfaceAuditSummary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  let penalty = 0;
  for (const finding of findings) {
    summary[finding.severity] += 1;
    penalty += SEVERITY_PENALTY[finding.severity];
  }

  return {
    ok: summary.critical === 0 && summary.high === 0,
    score: Math.max(0, 100 - penalty),
    findings,
    summary,
  };
}
