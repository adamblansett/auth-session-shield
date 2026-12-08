function decodeBase64UrlToUtf8(segment: string): string | null {
  if (!segment || !/^[A-Za-z0-9_-]+=*$/.test(segment)) {
    return null;
  }

  const normalized = segment
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .replace(/=+$/, '');

  if (normalized.length === 0 || normalized.length % 4 === 1) {
    return null;
  }

  const paddingLength = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(paddingLength);

  try {
    if (typeof globalThis.atob === 'function') {
      const binary = globalThis.atob(padded);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      if (typeof TextDecoder !== 'undefined') {
        return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
      }
      return binary;
    }

    if (typeof Buffer !== 'undefined') {
      return Buffer.from(padded, 'base64').toString('utf8');
    }

    return null;
  } catch {
    return null;
  }
}

/**
 * Safely decodes the payload claims of a JWT without verifying its signature
 * and without throwing on malformed input.
 *
 * Security note: NEVER trust decoded claims for authorization decisions on a
 * server; always verify signatures server-side.
 */
export function decodeJwtClaims(
  token: string,
): Record<string, unknown> | null {
  if (typeof token !== 'string' || token.length === 0) {
    return null;
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return null;
  }

  const headerSegment = parts[0];
  const payloadSegment = parts[1];
  if (!headerSegment || !payloadSegment) {
    return null;
  }

  const decoded = decodeBase64UrlToUtf8(payloadSegment);
  if (decoded === null) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(decoded);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Extracts the JWT `exp` claim in epoch milliseconds (`exp * 1000`), or
 * returns `null` if the token is malformed or lacks a finite numeric `exp`.
 */
export function getJwtExpiresAtMs(token: string): number | null {
  const claims = decodeJwtClaims(token);
  if (!claims) {
    return null;
  }

  const exp = claims['exp'];
  if (typeof exp !== 'number' || !Number.isFinite(exp)) {
    return null;
  }

  const expiresAtMs = exp * 1000;
  return Number.isFinite(expiresAtMs) ? expiresAtMs : null;
}

/**
 * Returns `true` if the JWT is expired (including `skewMs` buffer), malformed,
 * or missing a valid numeric `exp` claim.
 */
export function isJwtExpired(
  token: string,
  skewMs = 0,
  nowMs: number = Date.now(),
): boolean {
  const expiresAtMs = getJwtExpiresAtMs(token);
  if (expiresAtMs === null) {
    return true;
  }

  const safeSkewMs = Number.isFinite(skewMs) ? Math.max(0, skewMs) : 0;
  const safeNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  return safeNowMs >= expiresAtMs - safeSkewMs;
}
