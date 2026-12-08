export {
  decodeJwtClaims,
  getJwtExpiresAtMs,
  isJwtExpired,
} from './core/jwt.js';

export {
  createSessionStateMachine,
  SessionStateMachine,
  type LogoutReason,
  type SessionData,
  type SessionListener,
  type SessionSnapshot,
  type SessionStateMachineOptions,
  type SessionStatus,
} from './core/state-machine.js';

export {
  BroadcastChannelTabSync,
  compareRefreshClaims,
  MemoryTabSyncBus,
  type BroadcastChannelTabSyncOptions,
  type RefreshClaim,
  type TabSyncHandler,
  type TabSyncMessage,
  type TabSyncTransport,
} from './core/tab-sync.js';

export {
  auditClientAuthSurface,
  type AuditSeverity,
  type AuthAuditFinding,
  type AuthEndpointsConfig,
  type AuthSurfaceAuditReport,
  type AuthSurfaceAuditSummary,
  type ClientAuthSurfaceConfig,
  type CookieAttributesConfig,
  type CsrfProtectionConfig,
  type TokenStorageKind,
} from './core/security-audit.js';

export {
  AuthSessionError,
  createAuthSessionShield,
  type AuthSessionShield,
  type AuthSessionShieldOptions,
} from './core/shield.js';
