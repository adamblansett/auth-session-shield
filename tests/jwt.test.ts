import { describe, expect, it, vi } from 'vitest';
import {
  decodeJwtClaims,
  getJwtExpiresAtMs,
  isJwtExpired,
} from '../src/index.js';

function encodeBase64Url(value: string): string {
  return Buffer.from(value, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function makeFakeJwt(payload: unknown, header: unknown = { alg: 'HS256', typ: 'JWT' }): string {
  return `${encodeBase64Url(JSON.stringify(header))}.${encodeBase64Url(JSON.stringify(payload))}.fake-signature`;
}

describe('JWT claim and expiry helpers', () => {
  it('decodes base64url JWT claims including UTF-8 characters without padding', () => {
    const token = makeFakeJwt({
      sub: 'usr_123',
      name: 'Renée García — 🚀',
      roles: ['admin', 'editor'],
      exp: 1_750_000_000,
    });

    const claims = decodeJwtClaims(token);
    expect(claims).toEqual({
      sub: 'usr_123',
      name: 'Renée García — 🚀',
      roles: ['admin', 'editor'],
      exp: 1_750_000_000,
    });
  });

  it('decodes safely via Buffer fallback when global atob is unavailable', () => {
    const token = makeFakeJwt({ sub: 'node-fallback', exp: 1_800_000_000 });
    vi.stubGlobal('atob', undefined);
    try {
      expect(decodeJwtClaims(token)).toEqual({
        sub: 'node-fallback',
        exp: 1_800_000_000,
      });
      expect(getJwtExpiresAtMs(token)).toBe(1_800_000_000_000);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('returns null safely without throwing on malformed tokens', () => {
    const invalidJsonJwt = `${encodeBase64Url('{"alg":"HS256"}')}.${encodeBase64Url('{not-json')}.sig`;
    const arrayPayloadJwt = makeFakeJwt(['not', 'an', 'object']);
    const primitivePayloadJwt = makeFakeJwt('just-a-string');
    const invalidBase64Jwt = 'eyJhbGciOiJIUzI1NiJ9.!!!invalid!!!.sig';
    const badLengthJwt = 'eyJhbGciOiJIUzI1NiJ9.a.sig';

    expect(decodeJwtClaims('')).toBeNull();
    expect(decodeJwtClaims('not-a-jwt')).toBeNull();
    expect(decodeJwtClaims('only.two')).toBeNull();
    expect(decodeJwtClaims('a.b.c.d')).toBeNull();
    expect(decodeJwtClaims('.eyJleHAiOjF9.sig')).toBeNull();
    expect(decodeJwtClaims('hdr..sig')).toBeNull();
    expect(decodeJwtClaims(invalidJsonJwt)).toBeNull();
    expect(decodeJwtClaims(arrayPayloadJwt)).toBeNull();
    expect(decodeJwtClaims(primitivePayloadJwt)).toBeNull();
    expect(decodeJwtClaims(invalidBase64Jwt)).toBeNull();
    expect(decodeJwtClaims(badLengthJwt)).toBeNull();
    expect(decodeJwtClaims(null as unknown as string)).toBeNull();
  });

  it('extracts exp * 1000 safely and rejects missing or non-finite exp values', () => {
    expect(getJwtExpiresAtMs(makeFakeJwt({ exp: 1_700_000_123 }))).toBe(
      1_700_000_123_000,
    );
    expect(getJwtExpiresAtMs(makeFakeJwt({ sub: 'no-exp' }))).toBeNull();
    expect(getJwtExpiresAtMs(makeFakeJwt({ exp: '1700000123' }))).toBeNull();
    expect(getJwtExpiresAtMs(makeFakeJwt({ exp: null }))).toBeNull();
    expect(getJwtExpiresAtMs('malformed')).toBeNull();
  });

  it('evaluates isJwtExpired with skewMs and deterministic nowMs', () => {
    const expSeconds = 2_000_000;
    const expMs = expSeconds * 1000;
    const token = makeFakeJwt({ exp: expSeconds });

    expect(isJwtExpired(token, 0, expMs - 1)).toBe(false);
    expect(isJwtExpired(token, 0, expMs)).toBe(true);
    expect(isJwtExpired(token, 30_000, expMs - 30_001)).toBe(false);
    expect(isJwtExpired(token, 30_000, expMs - 30_000)).toBe(true);
    expect(isJwtExpired(token, 30_000, expMs + 5_000)).toBe(true);
  });

  it('fails closed in isJwtExpired for malformed tokens and missing exp claims', () => {
    expect(isJwtExpired('malformed-token')).toBe(true);
    expect(isJwtExpired(makeFakeJwt({ sub: 'no-exp' }))).toBe(true);
  });
});
