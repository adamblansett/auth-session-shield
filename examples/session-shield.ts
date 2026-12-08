import {
  MemoryTabSyncBus,
  createAuthSessionShield,
  decodeJwtClaims,
  getJwtExpiresAtMs,
  isJwtExpired,
} from '../src/index.js';

function createDemoJwt(sub: string, expSeconds: number): string {
  const encode = (obj: Record<string, unknown>): string =>
    Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
  return `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ sub, exp: expSeconds })}.demo-sig`;
}

async function main(): Promise<void> {
  const nowSec = Math.floor(Date.now() / 1000);
  const accessToken = createDemoJwt('usr_ada', nowSec + 300);

  // 1. Safe client-side JWT inspection (never replaces server signature checks)
  const claims = decodeJwtClaims(accessToken);
  const expiresAtMs = getJwtExpiresAtMs(accessToken);
  const expired = isJwtExpired(accessToken, 30_000);
  console.log('Decoded JWT claims:', claims);
  console.log('JWT expiresAtMs:', expiresAtMs, 'isExpired(30s skew):', expired);

  // 2. Cross-tab sync bus coordinating two tabs
  const bus = new MemoryTabSyncBus<{ email: string }>();
  let clock = Date.now();

  const tabA = createAuthSessionShield<{ email: string }>({
    tabId: 'tab-a',
    now: () => clock,
    tabSync: bus.createTransport('tab-a'),
    autoExtractJwtExpiry: true,
    idleTimeoutMs: 15 * 60_000,
    initialSession: {
      accessToken,
      user: { email: 'ada@example.com' },
    },
    refreshSession: async () => ({
      accessToken: createDemoJwt('usr_ada', Math.floor(clock / 1000) + 600),
      user: { email: 'ada@example.com' },
    }),
  });

  const tabB = createAuthSessionShield<{ email: string }>({
    tabId: 'tab-b',
    now: () => clock,
    tabSync: bus.createTransport('tab-b'),
    autoExtractJwtExpiry: true,
    idleTimeoutMs: 15 * 60_000,
    initialSession: {
      accessToken,
      user: { email: 'ada@example.com' },
    },
    onLogout: (reason) => {
      console.log('Tab B observed logout reason:', reason);
    },
  });

  console.log('Tab A derived expiresAt:', tabA.getSnapshot().expiresAt);

  // 3. Activity heartbeat in Tab A keeps Tab B's idle timer synchronized
  clock += 60_000;
  tabA.touch();
  console.log('Tab B lastActivityAt after Tab A touch:', tabB.getSnapshot().lastActivityAt);

  // 4. Structured logout reason propagates across tabs
  await tabA.logout('user');
  console.log('Tab B snapshot after logout:', {
    status: tabB.getSnapshot().status,
    reason: tabB.getSnapshot().reason,
    lastLogoutReason: tabB.getSnapshot().lastLogoutReason,
  });

  tabA.destroy();
  tabB.destroy();
  bus.clear();
}

void main();
