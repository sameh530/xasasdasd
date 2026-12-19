import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createServer as createViteServer } from 'vite';
import {
  buildDiscordAvatarUrl,
  createOAuthState,
  createSessionToken,
  DiscordOAuthError,
  exchangeDiscordCode,
  generatePkcePair,
  getAppBaseUrl,
  getDiscordRedirectUri,
  isDiscordConfigured,
  isOwnerKeyConfigured,
  peekOAuthState,
  resolveUserRole,
  revokeSessionToken,
  verifyDiscordIdToken,
  verifyOAuthState,
  verifyOwnerAccessKey,
  verifySessionToken,
  type DiscordProfileHint,
  type SessionPayload,
} from './auth.ts';
import {
  createRateLimitMiddleware,
  isAllowedRedirectUri,
  isSafeHostHeader,
  noSqlSanitizerMiddleware,
  securityHeadersMiddleware,
  validateScriptId,
} from './security.ts';
import {
  buildStage1Bootstrapper,
  computeClientProof,
  createDeliveryTicket,
  createSessionHeartbeatToken,
  encodeLuaPayload,
  escapeLuaString,
  EXTRACTION_KICK_MESSAGE_AR,
  inspectDeliveryClient,
  invalidateDeliveryTicket,
  renderBlockedBrowserHtml,
  resolveExecutorName,
  resolveHardwareIdentity,
  shieldFirewall,
  stage1DumpTracker,
  verifyAndConsumeDeliveryTicket,
  verifySessionHeartbeatToken,
} from './shield.ts';
import {
  adminRealtimeHub,
  formatSseFrame,
  type AdminRealtimeEventName,
} from './realtime.ts';
import { playerCommandBus } from './playerBus.ts';
import { havenStore } from './store.ts';
import {
  detectClientType,
  isPlayerSessionOnline,
  isSafeAnnouncementUrl,
  isSafeHttpImageUrl,
  isValidAnnouncementTone,
  maskAccessKeyPreview,
  normalizeDiscordIdInput,
  parsePlaceIds,
  sanitizePlayerDisplay,
  sanitizeSlug,
  validateCustomAccessKey,
  validateDiscordId,
  validateRawId,
  validateRobloxUserId,
  validateSlug,
  type AdminRole,
  type AuthUser,
  type BannedPlayerEntry,
  type PlayerSessionEntry,
  type RawAccessLog,
  type ScriptCategory,
  type ScriptItem,
  type ScriptKeyEntry,
  type ScriptProtectionMode,
  type ScriptStatus,
  type ScriptVisibility,
  type SuspiciousPlayerEntry,
} from './havenLogic.ts';

const ROBLOX_AVATAR_CACHE = new Map<string, { url: string | null; expiresAt: number }>();
const ROBLOX_AVATAR_CACHE_TTL_MS = 30 * 60 * 1000;
const ROBLOX_AVATAR_CACHE_MAX = 2_000;

function isSafeRobloxCdnUrl(rawUrl: unknown): rawUrl is string {
  if (typeof rawUrl !== 'string' || !rawUrl.trim() || rawUrl.length > 512) return false;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase();
    return host.endsWith('.rbxcdn.com') || host === 'rbxcdn.com';
  } catch {
    return false;
  }
}

function sanitizeNotificationPart(val: unknown, maxLen: number, stripPipe = false): string {
  if (typeof val !== 'string') return '';
  let cleaned = val.replace(/[\u0000-\u001F\u007F\r\n]+/g, ' ');
  if (stripPipe) {
    cleaned = cleaned.replace(/\|/g, '/');
  }
  return cleaned.replace(/\s+/g, ' ').trim().slice(0, maxLen);
}

async function fetchRobloxAvatarsBatch(userIds: string[]): Promise<Record<string, string | null>> {
  const now = Date.now();
  const result: Record<string, string | null> = {};
  const toFetch: string[] = [];

  for (const id of userIds) {
    const cached = ROBLOX_AVATAR_CACHE.get(id);
    if (cached && cached.expiresAt > now) {
      result[id] = cached.url;
    } else {
      toFetch.push(id);
    }
  }

  if (toFetch.length === 0) return result;

  try {
    const query = encodeURIComponent(toFetch.join(','));
    const resp = await fetch(
      `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${query}&size=150x150&format=Png&isCircular=false`,
      {
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5_000),
      }
    );

    if (resp.ok) {
      const json = (await resp.json().catch(() => null)) as {
        data?: Array<{ targetId?: number | string; state?: string; imageUrl?: string }>;
      } | null;
      const items = Array.isArray(json?.data) ? json.data : [];
      const found = new Set<string>();

      for (const item of items) {
        const tid = String(item?.targetId ?? '').trim();
        if (!tid || !toFetch.includes(tid)) continue;
        const safeUrl =
          item?.state === 'Completed' && isSafeRobloxCdnUrl(item.imageUrl)
            ? item.imageUrl.trim()
            : null;
        result[tid] = safeUrl;
        found.add(tid);
        if (ROBLOX_AVATAR_CACHE.size >= ROBLOX_AVATAR_CACHE_MAX) {
          const oldest = ROBLOX_AVATAR_CACHE.keys().next().value;
          if (oldest) ROBLOX_AVATAR_CACHE.delete(oldest);
        }
        ROBLOX_AVATAR_CACHE.set(tid, {
          url: safeUrl,
          expiresAt: now + ROBLOX_AVATAR_CACHE_TTL_MS,
        });
      }

      for (const id of toFetch) {
        if (!found.has(id)) {
          result[id] = null;
          ROBLOX_AVATAR_CACHE.set(id, { url: null, expiresAt: now + 5 * 60 * 1000 });
        }
      }
    } else {
      for (const id of toFetch) result[id] = null;
    }
  } catch {
    for (const id of toFetch) result[id] = null;
  }

  return result;
}

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE_NAME = 'haven_session';
const SESSION_COOKIE_MAX_AGE_SEC = 12 * 60 * 60; // 12 hours

interface AuthenticatedRequest extends Request {
  sessionUser?: SessionPayload;
  authUser?: AuthUser;
}

function getClientIp(req: Request): string {
  return String(req.ip || req.socket.remoteAddress || 'unknown').slice(0, 64);
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return null;
  const tok = header.slice(7).trim();
  return tok || null;
}

function parseCookieToken(req: Request): string | null {
  const raw = req.headers.cookie;
  if (!raw || typeof raw !== 'string') return null;
  for (const part of raw.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim();
    if (name === SESSION_COOKIE_NAME) {
      const value = part.slice(eq + 1).trim();
      if (!value) return null;
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return null;
}

function isHttpsRequest(req: Request): boolean {
  const xfProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return req.secure || xfProto === 'https';
}

function setSessionCookie(req: Request, res: Response, token: string): void {
  const secure = isHttpsRequest(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'Path=/',
    `Max-Age=${SESSION_COOKIE_MAX_AGE_SEC}`,
    secure ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (secure) {
    parts.push('Secure', 'Partitioned');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(req: Request, res: Response): void {
  const secure = isHttpsRequest(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'HttpOnly',
    'Path=/',
    'Max-Age=0',
    secure ? 'SameSite=None' : 'SameSite=Lax',
  ];
  if (secure) {
    parts.push('Secure', 'Partitioned');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function extractSessionToken(req: Request): { token: string | null; viaCookie: boolean } {
  const bearer = extractBearerToken(req);
  if (bearer) return { token: bearer, viaCookie: false };
  const cookieTok = parseCookieToken(req);
  if (cookieTok) return { token: cookieTok, viaCookie: true };
  return { token: null, viaCookie: false };
}

function verifyCookieMutationCsrf(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  if (req.headers['x-requested-with'] === 'HavenHub') return true;
  const originHeader = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  if (originHeader && hostHeader) {
    try {
      const originHost = new URL(originHeader).host.toLowerCase();
      if (originHost === hostHeader) return true;
    } catch {
      return false;
    }
  }
  return false;
}

async function buildAuthUser(session: SessionPayload): Promise<AuthUser> {
  const panelAdmins = await havenStore.getPanelAdmins();
  const { isAdmin, role } = resolveUserRole(
    session.discordId,
    havenStore.getEnvAdminIds(),
    panelAdmins
  );
  return {
    discordId: session.discordId,
    username: session.username,
    displayName: session.displayName,
    avatarUrl: session.avatarUrl,
    isAdmin,
    role,
    authMethod: session.authMethod,
  };
}

async function requireAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const { token, viaCookie } = extractSessionToken(req);
  if (!token) {
    res.status(401).json({ error: 'Authentication required' });
    return;
  }
  if (viaCookie && !verifyCookieMutationCsrf(req)) {
    res.status(403).json({ error: 'Cross-site request blocked' });
    return;
  }
  const session = verifySessionToken(token);
  if (!session) {
    if (viaCookie) clearSessionCookie(req, res);
    res.status(401).json({ error: 'Invalid or expired session token' });
    return;
  }
  try {
    req.sessionUser = session;
    req.authUser = await buildAuthUser(session);
    next();
  } catch {
    res.status(500).json({ error: 'Unable to verify session' });
  }
}

function requireAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  void requireAuth(req, res, () => {
    if (!req.authUser?.isAdmin) {
      res.status(403).json({
        code: 'ADMIN_REVOKED',
        error: 'Access denied: your Discord ID is not in the admin allowlist',
      });
      return;
    }
    next();
  });
}

function requireOwner(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  requireAdmin(req, res, () => {
    if (req.authUser?.role !== 'owner') {
      res.status(403).json({
        code: 'OWNER_REQUIRED',
        error: 'Owner privileges are required to modify administrator access',
      });
      return;
    }
    next();
  });
}

function isValidCategory(val: unknown): val is ScriptCategory {
  return (
    val === 'universal' ||
    val === 'combat' ||
    val === 'roleplay' ||
    val === 'utility' ||
    val === 'farming'
  );
}

function isValidStatus(val: unknown): val is ScriptStatus {
  return val === 'active' || val === 'updating' || val === 'patched';
}

function isValidVisibility(val: unknown): val is ScriptVisibility {
  return val === 'public' || val === 'unlisted' || val === 'disabled';
}

function isValidProtectionMode(val: unknown): val is ScriptProtectionMode {
  return val === 'shield' || val === 'keyed';
}

function isValidCoverKey(
  val: unknown
): val is 'universal' | 'archipelago' | 'metropolis' {
  return val === 'universal' || val === 'archipelago' || val === 'metropolis';
}

function isValidAdminRole(val: unknown): val is AdminRole {
  return val === 'owner' || val === 'admin';
}

function escapeJsonForScript(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function resolveRequestOrigin(req: Request): string {
  const configured = getAppBaseUrl();
  if (configured && configured !== 'http://localhost:3000') {
    return configured;
  }
  const host = typeof req.headers.host === 'string' ? req.headers.host.trim() : '';
  if (isSafeHostHeader(host)) {
    const proto =
      req.secure || req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
    return `${proto}://${host}`;
  }
  return configured;
}

function sanitizeKeyForAdmin(entry: ScriptKeyEntry): Omit<ScriptKeyEntry, 'boundHwidHash'> {
  const { boundHwidHash: _hiddenHash, ...safe } = entry;
  return safe;
}

function sanitizeSessionForAdmin(
  entry: PlayerSessionEntry
): Omit<PlayerSessionEntry, 'deviceHash'> {
  const { deviceHash: _hiddenHash, ...safe } = entry;
  return safe;
}

function sanitizeBanForAdmin(entry: BannedPlayerEntry): Omit<BannedPlayerEntry, 'deviceHash'> {
  const { deviceHash: _hiddenHash, ...safe } = entry;
  return safe;
}

function sanitizeSuspiciousForAdmin(
  entry: SuspiciousPlayerEntry
): Omit<SuspiciousPlayerEntry, 'deviceHash'> {
  const { deviceHash: _hiddenHash, ...safe } = entry;
  return safe;
}

async function recordHitAndBroadcast(
  rawId: string,
  slug: string,
  clientType: RawAccessLog['clientType'],
  statusCode: number,
  reason?: string
) {
  const result = await havenStore.recordRawHit(
    rawId,
    slug,
    clientType,
    statusCode,
    reason
  );
  adminRealtimeHub.broadcast('log:created', result);
  return result;
}

function safeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function rejectIfFirewallBanned(req: Request, res: Response): boolean {
  const clientIp = getClientIp(req);
  const ban = shieldFirewall.isBanned(clientIp);
  if (!ban.banned) return false;

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('Retry-After', String(ban.retryAfterSeconds));

  const inspection = inspectDeliveryClient(req.headers);
  if (inspection.isBrowser) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.status(403).send(renderBlockedBrowserHtml());
    return true;
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.status(403).send('-- [Haven Team] HTTP 403 Access Denied.\n');
  return true;
}

async function sendProtectedStage1Response(
  req: Request,
  res: Response,
  script: ScriptItem | undefined,
  rawIdForLog: string,
  slugForLog: string
): Promise<void> {
  if (rejectIfFirewallBanned(req, res)) return;

  const clientIp = getClientIp(req);
  const clientType = detectClientType(req.headers['user-agent']);
  const inspection = inspectDeliveryClient(req.headers);

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');

  if (!inspection.allowed) {
    const strike = shieldFirewall.recordStrike(clientIp, 1);
    await recordHitAndBroadcast(
      script?.rawId || rawIdForLog,
      script?.slug || slugForLog,
      clientType,
      403,
      `${inspection.reason}${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
    );
    if (inspection.isBrowser) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.status(403).send(renderBlockedBrowserHtml());
      return;
    }
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.status(403).send('-- [Haven Team] HTTP 403 Access Denied.\n');
    return;
  }

  res.setHeader('Content-Type', 'text/plain; charset=utf-8');

  if (!script || script.visibility === 'disabled') {
    await recordHitAndBroadcast(
      rawIdForLog,
      slugForLog,
      clientType,
      404,
      'Script not found or disabled'
    );
    res.status(404).send('-- [Haven Team] Script not found or disabled.\n');
    return;
  }

  const nowMs = Date.now();
  const ticket = createDeliveryTicket(
    script.rawId,
    script.slug,
    clientIp,
    nowMs,
    req.headers['user-agent']
  );
  const origin = resolveRequestOrigin(req);
  const headerHwid = resolveHardwareIdentity(req.headers);
  const executorLabel = resolveExecutorName('', req.headers);
  const stage1ClientLabel =
    clientType === 'Roblox Executor' && executorLabel !== 'Roblox Executor'
      ? executorLabel
      : clientType;

  // Track unredeemed Stage-1 tickets to catch print(game:HttpGet(...)) / dumpers
  const { priorUnredeemedCount } = stage1DumpTracker.track(
    {
      nonce: ticket.nonce,
      rawId: script.rawId,
      slug: script.slug,
      scriptId: script.id,
      scriptTitle: script.title,
      gameName: script.gameName,
      clientIp,
      executor: executorLabel,
      deviceHash: headerHwid?.hwidHash ?? null,
      devicePreview: headerHwid?.preview ?? 'Unknown',
      issuedAt: nowMs,
      expiresAt: ticket.exp,
    },
    nowMs
  );

  if (priorUnredeemedCount >= 1) {
    const strike = shieldFirewall.recordStrike(clientIp, 2, nowMs);
    void (async () => {
      try {
        const { entry, updatedSession } = await havenStore.recordSuspiciousActivity({
          robloxUserId: '0',
          username: 'Stage1-Dumper',
          displayName: `Stage1-Dumper (${executorLabel})`,
          scriptId: script.id,
          rawId: script.rawId,
          scriptTitle: script.title,
          gameName: script.gameName,
          placeId: '0',
          jobId: '',
          executor: executorLabel,
          devicePreview: headerHwid?.preview ?? 'Unknown',
          deviceHash: headerHwid?.hwidHash ?? null,
          reason: 'STAGE1_UNEXECUTED_DUMP',
        });
        adminRealtimeHub.broadcast('suspicious:upsert', {
          suspicious: sanitizeSuspiciousForAdmin(entry),
        });
        if (updatedSession) {
          adminRealtimeHub.broadcast('session:upsert', {
            session: sanitizeSessionForAdmin(updatedSession),
          });
        }
        if (headerHwid?.hwidHash) {
          playerCommandBus.dispatchByUserOrDevice(
            { robloxUserId: '0', deviceHash: headerHwid.hwidHash, scriptId: 'all' },
            'kick',
            EXTRACTION_KICK_MESSAGE_AR
          );
        }
        await recordHitAndBroadcast(
          script.rawId,
          script.slug,
          stage1ClientLabel,
          403,
          `SUSPICIOUS (${executorLabel}): STAGE1_UNEXECUTED_DUMP${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
        );
      } catch {
        // Best-effort security telemetry
      }
    })();
  }

  const stage1Lua = buildStage1Bootstrapper({
    origin,
    rawId: script.rawId,
    ticket,
    protectionMode: script.protectionMode,
  });

  res.status(200).send(stage1Lua);
}

async function startServer() {
  if (process.env.NODE_ENV === 'production') {
    const sessionSecret = process.env.SESSION_SECRET?.trim() || '';
    if (Buffer.byteLength(sessionSecret, 'utf8') < 32) {
      throw new Error('SESSION_SECRET must be configured with at least 32 bytes in production.');
    }
  }
  await havenStore.init();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(securityHeadersMiddleware);
  const standardJsonParser = express.json({ limit: '512kb' });
  const adminScriptJsonParser = express.json({ limit: '24mb' });
  app.use((req, res, next) => {
    if (
      (req.method === 'POST' && req.path === '/api/admin/scripts') ||
      (req.method === 'PUT' && req.path.startsWith('/api/admin/scripts/'))
    ) {
      next();
      return;
    }
    standardJsonParser(req, res, next);
  });
  app.use(noSqlSanitizerMiddleware);

  // Tiered rate limiters
  const authRateLimiter = createRateLimitMiddleware({
    windowMs: 15 * 60 * 1000,
    maxRequests: 25,
    keyPrefix: 'auth',
  });
  const ownerKeyRateLimiter = createRateLimitMiddleware({
    windowMs: 15 * 60 * 1000,
    maxRequests: 5,
    keyPrefix: 'owner-key',
  });
  const adminRateLimiter = createRateLimitMiddleware({
    windowMs: 60 * 1000,
    maxRequests: 180,
    keyPrefix: 'admin',
  });
  const publicApiRateLimiter = createRateLimitMiddleware({
    windowMs: 60 * 1000,
    maxRequests: 120,
    keyPrefix: 'api',
  });
  const shieldDeliveryRateLimiter = createRateLimitMiddleware({
    windowMs: 60 * 1000,
    maxRequests: 240,
    keyPrefix: 'shield',
  });
  const uptimeRateLimiter = createRateLimitMiddleware({
    windowMs: 60 * 1000,
    maxRequests: 300,
    keyPrefix: 'uptime',
  });

  // =========================================================================
  // 0. RENDER & 24/7 UPTIME KEEP-ALIVE ENDPOINTS (GET & HEAD)
  //    Point UptimeRobot / BetterStack / Render Health Check to /health or /ping
  // =========================================================================
  const handleUptimeCheck = (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    if (req.method === 'HEAD') {
      res.status(200).end();
      return;
    }
    res.status(200).json({
      status: 'ok',
      service: 'haven-hub',
      uptime: Math.floor(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  };

  app.get(['/health', '/ping', '/uptime', '/api/health'], uptimeRateLimiter, handleUptimeCheck);
  app.head(['/', '/health', '/ping', '/uptime', '/api/health'], uptimeRateLimiter, handleUptimeCheck);

  // =========================================================================
  // 1. HAVEN SHIELD PROTECTED 2-STAGE DELIVERY (LUARMOR-STYLE)
  //    Stage 1: GET /loader/:rawId/:filename (and /raw/* aliases)
  //    Stage 2: GET /v1/payload/:rawId?t=<single-use-ticket>&k=<optional-key>
  // =========================================================================
  const handleStage1ByRawId = async (req: Request, res: Response) => {
    const rawId = String(req.params.rawId || '').trim().toLowerCase();
    const rawFilename = String(req.params.filename || '').trim();
    const normalizedSlug = rawFilename.toLowerCase().endsWith('.lua')
      ? rawFilename.slice(0, -4).toLowerCase()
      : rawFilename.toLowerCase();

    if (!validateRawId(rawId) || !validateSlug(normalizedSlug).valid) {
      const inspection = inspectDeliveryClient(req.headers);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (inspection.isBrowser) {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.status(403).send(renderBlockedBrowserHtml());
        return;
      }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(400).send('-- [Haven Team] Invalid loader URL.\n');
      return;
    }

    try {
      const script = await havenStore.getScriptByRawIdAndSlug(rawId, normalizedSlug);
      await sendProtectedStage1Response(req, res, script, rawId, normalizedSlug);
    } catch {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(500).send('-- [Haven Team] Temporary server error.\n');
    }
  };

  app.get('/loader/:rawId/:filename', shieldDeliveryRateLimiter, handleStage1ByRawId);
  app.get('/raw/:rawId/:filename', shieldDeliveryRateLimiter, handleStage1ByRawId);

  app.get(['/loader/:slug', '/raw/:slug'], shieldDeliveryRateLimiter, async (req: Request, res: Response) => {
    const rawParam = String(req.params.slug || '');
    const normalizedSlug = rawParam.toLowerCase().endsWith('.lua')
      ? rawParam.slice(0, -4).toLowerCase()
      : rawParam.toLowerCase();

    if (!validateSlug(normalizedSlug).valid) {
      const inspection = inspectDeliveryClient(req.headers);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (inspection.isBrowser) {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.status(403).send(renderBlockedBrowserHtml());
        return;
      }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(400).send('-- [Haven Team] Invalid loader identifier.\n');
      return;
    }

    try {
      const script = await havenStore.getScriptBySlug(normalizedSlug);
      // Security: unlisted scripts MUST use /loader/:rawId/:filename so random rawId cannot be bypassed
      const publicOnlyScript = script && script.visibility === 'public' ? script : undefined;
      await sendProtectedStage1Response(
        req,
        res,
        publicOnlyScript,
        publicOnlyScript?.rawId || '',
        normalizedSlug
      );
    } catch {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(500).send('-- [Haven Team] Temporary server error.\n');
    }
  });

  // TAMPER & LIVE EXTRACTION BEACON:
  // Invoked by Stage-1 or Stage-2 live watchdog whenever hooks, loadstring replacement,
  // or extraction tools are detected. Immediately flags account as Suspicious in Admin Panel
  // and kicks all matching live sessions with the Arabic warning message.
  app.get('/v1/tamper/:rawId', shieldDeliveryRateLimiter, async (req: Request, res: Response) => {
    if (rejectIfFirewallBanned(req, res)) return;

    const rawId = String(req.params.rawId || '').trim().toLowerCase().slice(0, 16);
    const ticket = typeof req.query.t === 'string' ? req.query.t.trim() : '';
    const sessionToken = typeof req.query.s === 'string' ? req.query.s.trim() : '';
    const rawReason = typeof req.query.r === 'string' ? req.query.r.trim() : 'EXTRACTION_ATTEMPT';
    const safeReason = rawReason.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 48) || 'EXTRACTION_ATTEMPT';
    const rawUid = typeof req.query.uid === 'string' ? req.query.uid.trim() : '';
    let robloxUserId = validateRobloxUserId(rawUid) ? rawUid : '0';
    let username = sanitizePlayerDisplay(req.query.un, 48);
    let displayName = sanitizePlayerDisplay(req.query.dn, 48);
    const placeId = typeof req.query.pid === 'string' ? req.query.pid.trim().slice(0, 32) : '0';
    const jobId =
      typeof req.query.jid === 'string'
        ? req.query.jid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64)
        : '';
    const executorLabel = resolveExecutorName(req.query.ex, req.headers);
    const clientIp = getClientIp(req);
    const detectedClient = detectClientType(req.headers['user-agent']);
    const clientType =
      executorLabel !== 'Roblox Executor' ? executorLabel : detectedClient;

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');

    if (ticket) {
      invalidateDeliveryTicket(ticket);
    }

    let verifiedSessionId: string | null = null;
    let verifiedDeviceHash: string | null = null;
    let verifiedDevicePreview = 'Unknown';
    let scriptId = '';
    let scriptTitle = rawId || 'Protected Script';
    let gameName = 'Roblox';
    let slugForLog = 'tamper';

    if (sessionToken && validateRawId(rawId)) {
      const hb = verifySessionHeartbeatToken(sessionToken, rawId);
      if (hb.valid && hb.payload) {
        verifiedSessionId = hb.payload.sessionId;
        verifiedDeviceHash = hb.payload.hwidHash;
        scriptId = hb.payload.scriptId;
        if (robloxUserId === '0' && hb.payload.robloxUserId !== '0') {
          robloxUserId = hb.payload.robloxUserId;
        }
        const existingSession = await havenStore.getPlayerSessionById(hb.payload.sessionId);
        if (existingSession) {
          if (!username) username = existingSession.username;
          if (!displayName) displayName = existingSession.displayName;
          verifiedDevicePreview = existingSession.devicePreview || 'Unknown';
          scriptTitle = existingSession.scriptTitle || scriptTitle;
          gameName = existingSession.gameName || gameName;
        }
      }
    }

    if (validateRawId(rawId)) {
      const allScripts = await havenStore.getAllScripts();
      const matchedScript = allScripts.find((s) => s.rawId === rawId);
      if (matchedScript) {
        scriptId = matchedScript.id;
        scriptTitle = matchedScript.title;
        gameName = matchedScript.gameName;
        slugForLog = matchedScript.slug;
      }
    }

    const strike = shieldFirewall.recordStrike(clientIp, 3);

    try {
      const { entry, updatedSession } = await havenStore.recordSuspiciousActivity({
        robloxUserId,
        username: username || (robloxUserId !== '0' ? `User_${robloxUserId}` : 'Unknown'),
        displayName: displayName || username || (robloxUserId !== '0' ? `User_${robloxUserId}` : 'Unknown'),
        scriptId: scriptId || rawId || 'unknown',
        rawId: validateRawId(rawId) ? rawId : 'tamper',
        scriptTitle,
        gameName,
        placeId: placeId || '0',
        jobId,
        executor: executorLabel,
        devicePreview: verifiedDevicePreview,
        deviceHash: verifiedDeviceHash,
        reason: safeReason,
        sessionId: verifiedSessionId,
      });

      adminRealtimeHub.broadcast('suspicious:upsert', {
        suspicious: sanitizeSuspiciousForAdmin(entry),
      });

      if (updatedSession) {
        adminRealtimeHub.broadcast('session:upsert', {
          session: sanitizeSessionForAdmin(updatedSession),
        });
      }

      // Immediately terminate any active long-polling sessions for this suspicious account
      if (verifiedSessionId) {
        playerCommandBus.dispatchBySession(
          verifiedSessionId,
          'kick',
          EXTRACTION_KICK_MESSAGE_AR
        );
      }
      playerCommandBus.dispatchByUserOrDevice(
        { robloxUserId, deviceHash: verifiedDeviceHash, scriptId: 'all' },
        'kick',
        EXTRACTION_KICK_MESSAGE_AR
      );

      await recordHitAndBroadcast(
        validateRawId(rawId) ? rawId : 'tamper',
        slugForLog,
        clientType,
        403,
        `SUSPICIOUS (${entry.username} / ${entry.robloxUserId}): ${safeReason}${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
      );
    } catch {
      // Best-effort security telemetry
    }

    res.status(403).send(`KICK:${EXTRACTION_KICK_MESSAGE_AR}\n`);
  });

  app.get('/v1/payload/:rawId', shieldDeliveryRateLimiter, async (req: Request, res: Response) => {
    if (rejectIfFirewallBanned(req, res)) return;

    const rawId = String(req.params.rawId || '').trim().toLowerCase();
    const ticket = typeof req.query.t === 'string' ? req.query.t.trim() : '';
    const scriptKey = typeof req.query.k === 'string' ? req.query.k.trim() : '';
    const clientAnalyticsId = typeof req.query.h === 'string' ? req.query.h.trim().slice(0, 128) : '';
    const placeId = typeof req.query.pid === 'string' ? req.query.pid.trim().slice(0, 32) : '';
    const clientProof = typeof req.query.p === 'string' ? req.query.p.trim().slice(0, 32) : '';
    const rawUid = typeof req.query.uid === 'string' ? req.query.uid.trim() : '';
    const robloxUserId = validateRobloxUserId(rawUid) ? rawUid : '0';
    const playerUsername =
      sanitizePlayerDisplay(req.query.un, 48) ||
      (robloxUserId !== '0' ? `User_${robloxUserId}` : 'Unknown');
    const playerDisplayName =
      sanitizePlayerDisplay(req.query.dn, 48) || playerUsername;
    const jobId =
      typeof req.query.jid === 'string'
        ? req.query.jid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64)
        : '';
    const executorLabel = resolveExecutorName(req.query.ex, req.headers);
    const clientIp = getClientIp(req);
    const detectedClient = detectClientType(req.headers['user-agent']);
    const clientType =
      executorLabel !== 'Roblox Executor' ? executorLabel : detectedClient;
    const inspection = inspectDeliveryClient(req.headers);

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');

    if (!inspection.allowed) {
      const strike = shieldFirewall.recordStrike(clientIp, 1);
      await recordHitAndBroadcast(
        rawId,
        'payload',
        clientType,
        403,
        `${inspection.reason}${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
      );
      if (inspection.isBrowser) {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.status(403).send(renderBlockedBrowserHtml());
        return;
      }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.status(403).send('-- [Haven Team] HTTP 403 Access Denied.\n');
      return;
    }

    res.setHeader('Content-Type', 'text/plain; charset=utf-8');

    if (!validateRawId(rawId)) {
      res.status(400).send('-- [Haven Team] HTTP 400 Invalid Request.\n');
      return;
    }

    const ticketCheck = verifyAndConsumeDeliveryTicket(
      ticket,
      rawId,
      clientIp,
      Date.now(),
      req.headers['user-agent']
    );
    if (!ticketCheck.valid || !ticketCheck.payload) {
      const strike = shieldFirewall.recordStrike(clientIp, 1);
      await recordHitAndBroadcast(
        rawId,
        'payload',
        clientType,
        403,
        `${ticketCheck.reason || 'Invalid delivery ticket'}${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
      );
      res.status(403).send('-- [Haven Team] HTTP 403 Access Denied.\n');
      return;
    }

    const { slug, challenge, mul, add } = ticketCheck.payload;

    const expectedProof = computeClientProof(challenge, clientAnalyticsId, placeId, mul, add);
    if (!clientAnalyticsId || !clientProof || !safeStringEqual(clientProof, expectedProof)) {
      const strike = shieldFirewall.recordStrike(clientIp, 2);
      await recordHitAndBroadcast(
        rawId,
        slug,
        clientType,
        403,
        `Access verification failed${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
      );
      res.status(403).send('-- [Haven Team] HTTP 403 Access Denied.\n');
      return;
    }

    const hwidIdentity = resolveHardwareIdentity(req.headers, clientAnalyticsId);
    if (!hwidIdentity) {
      const strike = shieldFirewall.recordStrike(clientIp, 2);
      await recordHitAndBroadcast(
        rawId,
        slug,
        clientType,
        403,
        `Client verification failed${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
      );
      res.status(403).send('-- [Haven Team] HTTP 403 Access Denied.\n');
      return;
    }

    try {
      const script = await havenStore.getScriptByRawIdAndSlug(rawId, slug);
      if (!script || script.visibility === 'disabled') {
        await recordHitAndBroadcast(rawId, slug, clientType, 404, 'Script disabled');
        res.status(404).send('-- [Haven Team] Script unavailable.\n');
        return;
      }

      if (
        Array.isArray(script.allowedPlaceIds) &&
        script.allowedPlaceIds.length > 0 &&
        !script.allowedPlaceIds.includes(placeId)
      ) {
        shieldFirewall.recordStrike(clientIp, 1);
        await recordHitAndBroadcast(
          script.rawId,
          script.slug,
          clientType,
          403,
          `Unauthorized Roblox PlaceId (${placeId || 'none'})`
        );
        res
          .status(403)
          .send('warn("[Haven Team] HTTP 403 Access Denied.")\n');
        return;
      }

      const banCheck = await havenStore.isPlayerBanned(
        robloxUserId,
        hwidIdentity.hwidHash,
        script.id
      );
      if (banCheck.banned) {
        shieldFirewall.recordStrike(clientIp, 1);
        await recordHitAndBroadcast(
          script.rawId,
          script.slug,
          clientType,
          403,
          `Banned player blocked: ${playerUsername} (${robloxUserId}) — ${banCheck.reason || 'Banned'}`
        );
        const safeBanMsg = escapeLuaString(
          banCheck.reason || 'You are banned from using Haven Team scripts.'
        );
        res.status(403).send(`warn("[Haven Team] ${safeBanMsg}")\n`);
        return;
      }

      let validatedKeyId: string | undefined;
      if (script.protectionMode === 'keyed') {
        const keyResult = await havenStore.validateAndConsumeKey(
          scriptKey,
          script.id,
          hwidIdentity
        );
        if (!keyResult.valid) {
          const strike = shieldFirewall.recordStrike(
            clientIp,
            keyResult.hwidMismatch ? 2 : 1
          );
          await recordHitAndBroadcast(
            script.rawId,
            script.slug,
            clientType,
            403,
            `${keyResult.reason || 'Invalid key'} (${playerUsername} / ${robloxUserId})${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
          );
          const safeWarn = escapeLuaString(keyResult.reason || 'Access Denied');
          res.status(403).send(`warn("[Haven Team] ${safeWarn}")\n`);
          return;
        }
        validatedKeyId = keyResult.keyId;
      }

      const maskedKey =
        script.protectionMode === 'keyed'
          ? maskAccessKeyPreview(scriptKey)
          : null;

      const liveSession = await havenStore.upsertPlayerSession({
        robloxUserId,
        username: playerUsername,
        displayName: playerDisplayName,
        scriptId: script.id,
        rawId: script.rawId,
        scriptTitle: script.title,
        gameName: script.gameName,
        placeId: placeId || '0',
        jobId,
        executor: executorLabel,
        devicePreview: hwidIdentity.preview,
        deviceHash: hwidIdentity.hwidHash,
        keyId: validatedKeyId ?? null,
        keyPreview: maskedKey,
      });

      // Push live player session instantaneously to all connected Admin Dashboards
      adminRealtimeHub.broadcast('session:upsert', {
        session: sanitizeSessionForAdmin(liveSession),
      });

      await recordHitAndBroadcast(
        script.rawId,
        script.slug,
        clientType,
        200,
        `${playerUsername} (${robloxUserId}) · Place ${placeId || '0'} · ${executorLabel}`
      );

      // Live heartbeat for BOTH keyless & keyed scripts (enforces remote kick, player ban,
      // script disable, key revocation, and real-time online presence).
      const heartbeatOptions = {
        origin: resolveRequestOrigin(req),
        rawId: script.rawId,
        sessionToken: createSessionHeartbeatToken(
          liveSession.id,
          script.id,
          script.rawId,
          validatedKeyId ?? null,
          hwidIdentity.hwidHash,
          robloxUserId
        ),
      };

      const encryptedLua = encodeLuaPayload(script.code, heartbeatOptions);
      res.status(200).send(encryptedLua);
    } catch {
      res.status(500).send('-- [Haven Team] Temporary server error.\n');
    }
  });

  // LIVE SESSION HEARTBEAT + INSTANT HTTP LONG-POLLING (`?lp=1`):
  // Holds connection open up to 24s so admin Kick / Ban / Key Revoke / Script Disable
  // executes on the Roblox client in < 1 second instead of waiting 15–30 seconds!
  app.get('/v1/heartbeat/:rawId', shieldDeliveryRateLimiter, async (req: Request, res: Response) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');

    const inspection = inspectDeliveryClient(req.headers);
    if (!inspection.allowed) {
      res.status(403).send('REVOKED:Access Denied');
      return;
    }

    const rawId = String(req.params.rawId || '').trim().toLowerCase();
    const sessionToken = typeof req.query.s === 'string' ? req.query.s.trim() : '';
    const livePlaceId = typeof req.query.pid === 'string' ? req.query.pid.trim().slice(0, 32) : '';
    const liveJobId =
      typeof req.query.jid === 'string'
        ? req.query.jid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64)
        : '';
    const useLongPoll = req.query.lp === '1';
    const isRejoin = req.query.rejoin === '1';
    const rawLiveUid = typeof req.query.uid === 'string' ? req.query.uid.trim() : '';
    const liveRobloxUserId = validateRobloxUserId(rawLiveUid) ? rawLiveUid : undefined;
    const liveUsername = sanitizePlayerDisplay(req.query.un, 48) || undefined;
    const liveDisplayName = sanitizePlayerDisplay(req.query.dn, 48) || undefined;
    const liveExecutor = resolveExecutorName(req.query.ex, req.headers);
    const detectedHeartbeatClient = detectClientType(req.headers['user-agent']);
    const resolveLogClient = (sessionObj?: PlayerSessionEntry | null) => {
      if (liveExecutor !== 'Roblox Executor') return liveExecutor;
      if (sessionObj?.executor && sessionObj.executor !== 'Roblox Executor') {
        return sessionObj.executor;
      }
      return detectedHeartbeatClient;
    };

    const sendNotifyFrame = (title: string | undefined, message: string | undefined) => {
      if (res.writableEnded || res.destroyed) return;
      const safeTitle = sanitizeNotificationPart(title, 60, true) || 'Haven hub';
      const safeMessage = sanitizeNotificationPart(message, 240, false);
      if (!safeMessage) {
        res.status(200).send('OK');
        return;
      }
      res.status(200).send(`NOTIFY:${safeTitle}|${safeMessage}`);
    };

    if (!validateRawId(rawId)) {
      res.status(200).send('REVOKED:Invalid script');
      return;
    }

    const verified = verifySessionHeartbeatToken(sessionToken, rawId);
    if (!verified.valid || !verified.payload) {
      res.status(200).send('REVOKED:Session expired');
      return;
    }

    const deliverAction = async (
      action: 'kick' | 'revoke',
      reason: string | undefined,
      sessionObj?: PlayerSessionEntry | null
    ) => {
      if (res.writableEnded || res.destroyed) return;
      if (sessionObj) {
        adminRealtimeHub.broadcast('session:upsert', {
          session: sanitizeSessionForAdmin(sessionObj),
        });
      }
      const safeReason = (
        reason || (action === 'kick' ? 'Session stopped by admin.' : 'Access revoked.')
      ).replace(/[\r\n]/g, ' ');
      await recordHitAndBroadcast(
        rawId,
        'heartbeat',
        resolveLogClient(sessionObj),
        403,
        `${action === 'kick' ? 'Live session kicked' : 'Live session terminated'} (${verified.payload!.robloxUserId}): ${safeReason}`
      );
      res.status(200).send(`${action === 'kick' ? 'KICK' : 'REVOKED'}:${safeReason}`);
    };

    try {
      const outcome = await havenStore.processSessionHeartbeat({
        sessionId: verified.payload.sessionId,
        scriptId: verified.payload.scriptId,
        keyId: verified.payload.keyId,
        hwidHash: verified.payload.hwidHash,
        robloxUserId: verified.payload.robloxUserId,
        placeId: livePlaceId,
        jobId: liveJobId,
        rejoin: isRejoin,
        username: liveUsername,
        displayName: liveDisplayName,
        liveRobloxUserId,
        executor: liveExecutor,
      });

      if (outcome.action === 'kick' || outcome.action === 'revoke') {
        await deliverAction(outcome.action, outcome.reason, outcome.session);
        return;
      }

      if (outcome.session) {
        adminRealtimeHub.broadcast('session:upsert', {
          session: sanitizeSessionForAdmin(outcome.session),
        });
      }

      if (isRejoin) {
        const actorName =
          outcome.session?.username || liveUsername || verified.payload.robloxUserId;
        const actorUid =
          outcome.session?.robloxUserId || liveRobloxUserId || verified.payload.robloxUserId;
        const resolvedExec = resolveLogClient(outcome.session);
        await recordHitAndBroadcast(
          rawId,
          'rejoin',
          resolvedExec,
          200,
          `Auto-Rejoin: ${actorName} (${actorUid}) · Place ${livePlaceId || '0'} · ${resolvedExec}`
        );
      }

      const queuedNote = playerCommandBus.consumePendingNotification(
        verified.payload.sessionId
      );
      if (queuedNote) {
        sendNotifyFrame(queuedNote.title, queuedNote.message);
        return;
      }

      if (!useLongPoll) {
        res.status(200).send('OK');
        return;
      }

      // Hold HTTP long-poll connection open up to 24s for instantaneous command push (<1s latency)
      const ac = new AbortController();
      const onClose = () => ac.abort();
      req.on('close', onClose);

      try {
        const pushed = await playerCommandBus.waitForCommand(
          {
            sessionId: verified.payload.sessionId,
            scriptId: verified.payload.scriptId,
            keyId: verified.payload.keyId,
            hwidHash: verified.payload.hwidHash,
            robloxUserId: verified.payload.robloxUserId,
          },
          24_000,
          ac.signal
        );

        if (res.writableEnded || res.destroyed) return;

        if (pushed.action === 'notify') {
          sendNotifyFrame(pushed.title, pushed.reason);
          return;
        }

        if (pushed.action === 'kick' || pushed.action === 'revoke') {
          // Confirm final session status in DB & broadcast to Admin Console
          const confirmed = await havenStore.processSessionHeartbeat({
            sessionId: verified.payload.sessionId,
            scriptId: verified.payload.scriptId,
            keyId: verified.payload.keyId,
            hwidHash: verified.payload.hwidHash,
            robloxUserId: verified.payload.robloxUserId,
            placeId: livePlaceId,
            jobId: liveJobId,
          });
          await deliverAction(
            pushed.action,
            pushed.reason || confirmed.reason,
            confirmed.session || outcome.session
          );
          return;
        }

        // Refresh lastSeenAt before returning OK so presence stays continuously green
        await havenStore.processSessionHeartbeat({
          sessionId: verified.payload.sessionId,
          scriptId: verified.payload.scriptId,
          keyId: verified.payload.keyId,
          hwidHash: verified.payload.hwidHash,
          robloxUserId: verified.payload.robloxUserId,
          placeId: livePlaceId,
          jobId: liveJobId,
        });
        res.status(200).send('OK');
      } finally {
        req.off('close', onClose);
      }
    } catch {
      if (!res.writableEnded && !res.destroyed) {
        res.status(200).send('RETRY');
      }
    }
  });

  // =========================================================================
  // 2. PUBLIC CONFIGURATION & PUBLIC SCRIPT CATALOG (ZERO SOURCE CODE!)
  // =========================================================================
  app.get('/api/config', publicApiRateLimiter, async (_req: Request, res: Response) => {
    try {
      const [admins, announcement] = await Promise.all([
        havenStore.getAllAdmins(),
        havenStore.getAnnouncement(),
      ]);
      res.json({
        discordConfigured: isDiscordConfigured(),
        ownerConfigured: admins.length > 0,
        ownerKeyConfigured: isOwnerKeyConfigured() && havenStore.getEnvAdminIds().length > 0,
        appUrl: getAppBaseUrl(),
        discordRedirectUri: getDiscordRedirectUri(),
        announcement,
      });
    } catch {
      res.status(500).json({ error: 'Unable to load public configuration' });
    }
  });

  app.get('/api/scripts', publicApiRateLimiter, async (_req: Request, res: Response) => {
    try {
      const scripts = await havenStore.getPublicScripts();
      res.json({ scripts });
    } catch {
      res.status(500).json({ error: 'Unable to load script library' });
    }
  });

  // =========================================================================
  // 3. UNIFIED DISCORD OAUTH2 + OIDC PKCE POPUP AUTH (ZERO RENDER 429!)
  // =========================================================================
  app.get('/api/auth/discord/url', authRateLimiter, (req: Request, res: Response) => {
    if (!isDiscordConfigured()) {
      res.status(503).json({
        error:
          'Discord OAuth credentials (DISCORD_CLIENT_ID / DISCORD_CLIENT_SECRET) are not configured yet.',
        redirectUri: getDiscordRedirectUri(),
      });
      return;
    }

    const baseOrigin = getAppBaseUrl();
    const rawRequested =
      typeof req.query.redirectUri === 'string' ? req.query.redirectUri.trim() : '';

    if (rawRequested && !isAllowedRedirectUri(rawRequested, baseOrigin)) {
      res.status(400).json({ error: 'Redirect URI is not allowed' });
      return;
    }

    const redirectUri = rawRequested
      ? rawRequested.replace(/\/+$/, '')
      : getDiscordRedirectUri();

    const clientId = process.env.DISCORD_CLIENT_ID!.trim();
    const oidcNonce = crypto.randomBytes(16).toString('hex');
    const { codeVerifier, codeChallenge } = generatePkcePair();
    const state = createOAuthState(redirectUri, oidcNonce);

    const params = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: 'code',
      scope: 'openid identify',
      state,
      nonce: oidcNonce,
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      prompt: 'consent',
    });

    res.json({
      url: `https://discord.com/oauth2/authorize?${params.toString()}`,
      redirectUri,
      clientId,
      state,
      codeVerifier,
    });
  });

  const handleDiscordCallback = async (req: Request, res: Response) => {
    const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
    const state = typeof req.query.state === 'string' ? req.query.state.trim() : '';
    const oauthError = typeof req.query.error === 'string' ? req.query.error.trim() : '';

    const appOrigin = new URL(getAppBaseUrl()).origin;

    const renderPopupResponse = (
      payload: Record<string, unknown>,
      targetOrigin: string,
      status = 200
    ) => {
      const cspNonce = crypto.randomBytes(16).toString('base64');
      res.status(status);
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader(
        'Content-Security-Policy',
        `default-src 'none'; script-src 'nonce-${cspNonce}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'`
      );
      const isOk =
        payload.type === 'HAVEN_DISCORD_AUTH_SUCCESS' ||
        payload.type === 'HAVEN_DISCORD_CODE';
      res.send(`<!doctype html>
<html lang="ar" dir="rtl">
  <head>
    <meta charset="utf-8" />
    <title>Haven hub — Discord Authentication</title>
    <style>
      body { font-family: system-ui, sans-serif; background: #06080B; color: #F1F5F9; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
      .card { background: #0D1117; border: 1px solid rgba(255,255,255,0.08); border-radius: 14px; padding: 28px 36px; text-align: center; max-width: 380px; }
    </style>
  </head>
  <body>
    <div class="card">
      <p>${isOk ? 'جارٍ إكمال توثيق حسابك عبر ديسكورد...' : 'تعذر إكمال المصادقة عبر ديسكورد.'}</p>
    </div>
    <script nonce="${cspNonce}">
      (function () {
        var data = ${escapeJsonForScript(payload)};
        var targetOrigin = ${escapeJsonForScript(targetOrigin)};
        if (window.opener) {
          window.opener.postMessage(data, targetOrigin);
          window.close();
        } else {
          window.location.href = '/';
        }
      })();
    </script>
  </body>
</html>`);
    };

    if (oauthError) {
      renderPopupResponse(
        {
          type: 'HAVEN_DISCORD_AUTH_ERROR',
          error: oauthError === 'access_denied' ? 'تم إلغاء تسجيل الدخول من Discord.' : 'Discord authentication failed',
        },
        appOrigin,
        400
      );
      return;
    }

    // Peek signed state without consuming yet so /api/auth/discord/complete consumes it atomically
    const stateCheck = peekOAuthState(state);
    if (
      !code ||
      !stateCheck.valid ||
      !stateCheck.redirectUri ||
      !isAllowedRedirectUri(stateCheck.redirectUri, appOrigin)
    ) {
      renderPopupResponse(
        {
          type: 'HAVEN_DISCORD_AUTH_ERROR',
          error: 'Invalid or expired OAuth state',
        },
        appOrigin,
        400
      );
      return;
    }

    const verifiedOrigin = new URL(stateCheck.redirectUri).origin;

    // Hand the authorization code & signed state back to the opener window so the user's
    // browser exchanges the PKCE code directly with Discord (bypassing Render shared IP 429s).
    renderPopupResponse(
      {
        type: 'HAVEN_DISCORD_CODE',
        code,
        state,
      },
      verifiedOrigin
    );
  };

  app.get(
    ['/auth/discord/callback', '/auth/discord/callback/'],
    authRateLimiter,
    handleDiscordCallback
  );

  // Completes Discord OAuth either via RS256-verified OIDC id_token (zero Render-to-Discord
  // requests!) OR server-side PKCE code exchange fallback if the browser could not exchange.
  app.post('/api/auth/discord/complete', authRateLimiter, async (req: Request, res: Response) => {
    const clientId = process.env.DISCORD_CLIENT_ID?.trim();
    if (!isDiscordConfigured() || !clientId) {
      res.status(503).json({ error: 'Discord OAuth is not configured on the server.' });
      return;
    }

    const state = typeof req.body?.state === 'string' ? req.body.state.trim() : '';
    const idToken = typeof req.body?.idToken === 'string' ? req.body.idToken.trim() : '';
    const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
    const codeVerifier =
      typeof req.body?.codeVerifier === 'string' ? req.body.codeVerifier.trim() : '';
    const rawProfileHint =
      req.body?.profileHint && typeof req.body.profileHint === 'object'
        ? (req.body.profileHint as DiscordProfileHint)
        : undefined;

    const appOrigin = new URL(getAppBaseUrl()).origin;
    const stateCheck = verifyOAuthState(state);
    if (
      !stateCheck.valid ||
      !stateCheck.redirectUri ||
      !isAllowedRedirectUri(stateCheck.redirectUri, appOrigin)
    ) {
      res.status(400).json({ error: 'Invalid or expired OAuth state. Please try again.' });
      return;
    }

    try {
      let discordUser;
      if (idToken) {
        discordUser = await verifyDiscordIdToken(
          idToken,
          clientId,
          stateCheck.oidcNonce,
          rawProfileHint
        );
      } else if (code) {
        discordUser = await exchangeDiscordCode(
          code,
          stateCheck.redirectUri,
          codeVerifier || undefined,
          stateCheck.oidcNonce
        );
      } else {
        res.status(400).json({ error: 'Missing Discord authorization credentials.' });
        return;
      }

      const avatarUrl = buildDiscordAvatarUrl(discordUser.id, discordUser.avatar);
      const sessionPayload = {
        discordId: discordUser.id,
        username: discordUser.username,
        displayName: discordUser.global_name || discordUser.username,
        avatarUrl,
        authMethod: 'discord' as const,
      };
      const token = createSessionToken(sessionPayload);
      const authUser = await buildAuthUser({
        ...sessionPayload,
        jti: '0'.repeat(32),
        iat: Date.now(),
        exp: Date.now() + 1000 * 60 * 60 * 12,
      });

      setSessionCookie(req, res, token);
      res.json({ token, user: authUser });
    } catch (err) {
      const safeError =
        err instanceof DiscordOAuthError
          ? err.userMessage
          : 'Discord authentication failed';
      const status = err instanceof DiscordOAuthError ? err.httpStatus : 500;
      if (!(err instanceof DiscordOAuthError)) {
        console.warn('[DiscordAuth] Unexpected error during /api/auth/discord/complete.');
      }
      res.status(status).json({ error: safeError });
    }
  });

  app.post('/api/auth/owner-key', ownerKeyRateLimiter, async (req: Request, res: Response) => {
    const envAdmins = havenStore.getEnvAdminIds();
    if (!isOwnerKeyConfigured() || envAdmins.length === 0) {
      res.status(503).json({ error: 'Owner access key login is not enabled.' });
      return;
    }

    const accessKey =
      typeof req.body?.accessKey === 'string' ? req.body.accessKey.trim() : '';
    if (!verifyOwnerAccessKey(accessKey)) {
      res.status(401).json({ error: 'Invalid owner access key.' });
      return;
    }

    try {
      const ownerDiscordId = envAdmins[0];
      const sessionPayload = {
        discordId: ownerDiscordId,
        username: 'haven_owner',
        displayName: 'Haven Owner',
        avatarUrl: null,
        authMethod: 'owner_key' as const,
      };
      const token = createSessionToken(sessionPayload);
      const authUser = await buildAuthUser({
        ...sessionPayload,
        jti: '0'.repeat(32),
        iat: Date.now(),
        exp: Date.now() + 1000 * 60 * 60 * 12,
      });
      setSessionCookie(req, res, token);
      res.json({ token, user: authUser });
    } catch {
      res.status(500).json({ error: 'Unable to complete owner authentication.' });
    }
  });

  // Persistent session restore endpoint (reads signed HttpOnly cookie so refreshing stays logged in securely)
  app.get('/api/auth/session', publicApiRateLimiter, async (req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    const { token, viaCookie } = extractSessionToken(req);
    if (!token) {
      res.json({ authenticated: false });
      return;
    }
    const session = verifySessionToken(token);
    if (!session) {
      if (viaCookie) clearSessionCookie(req, res);
      res.json({ authenticated: false });
      return;
    }
    try {
      const user = await buildAuthUser(session);
      res.json({ authenticated: true, token, user });
    } catch {
      res.status(500).json({ error: 'Unable to restore session' });
    }
  });

  app.get('/api/auth/me', authRateLimiter, requireAuth, (req: AuthenticatedRequest, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.json({ user: req.authUser });
  });

  app.post('/api/auth/logout', authRateLimiter, (req: Request, res: Response) => {
    const { token, viaCookie } = extractSessionToken(req);
    if (viaCookie && !verifyCookieMutationCsrf(req)) {
      res.status(403).json({ error: 'Cross-site request blocked' });
      return;
    }
    if (token) {
      revokeSessionToken(token);
    }
    clearSessionCookie(req, res);
    res.json({ signedOut: true });
  });

  // =========================================================================
  // 4. ADMIN PANEL API (STRICT RBAC + REAL-TIME LIVE STREAM + VERIFICATION)
  // =========================================================================
  app.use('/api/admin', adminRateLimiter);

  // Instant live admin permission check (called on every tab switch and after every admin action)
  app.get('/api/admin/verify', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.json({
      ok: true,
      user: req.authUser,
      verifiedAt: new Date().toISOString(),
    });
  });

  // Real-time Server-Sent Events stream (authenticated via Authorization: Bearer header)
  app.get('/api/admin/stream', requireAdmin, (req: AuthenticatedRequest, res: Response) => {
    const authUser = req.authUser!;
    const sessionUser = req.sessionUser!;

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const writeEvent = (event: AdminRealtimeEventName, payload: unknown) => {
      if (res.writableEnded || res.destroyed) return;
      res.write(formatSseFrame(event, payload));
    };

    const subscriberId = adminRealtimeHub.subscribe({
      discordId: authUser.discordId,
      send: writeEvent,
      close: () => {
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      },
    });

    writeEvent('connected', {
      connectedAt: new Date().toISOString(),
      discordId: authUser.discordId,
      role: authUser.role,
    });

    const keepAliveTimer = setInterval(() => {
      if (res.writableEnded || res.destroyed) return;
      res.write(': ping\n\n');
    }, 20_000);

    // Periodic server-side privilege re-check while stream stays open
    const privilegeTimer = setInterval(async () => {
      if (res.writableEnded || res.destroyed) return;
      try {
        const fresh = await buildAuthUser(sessionUser);
        if (!fresh.isAdmin) {
          writeEvent('auth:revoked', {
            reason: 'Admin privileges revoked.',
            revokedAt: new Date().toISOString(),
          });
          res.end();
        }
      } catch {
        // Keep stream alive on transient store lookup error
      }
    }, 30_000);

    req.on('close', () => {
      clearInterval(keepAliveTimer);
      clearInterval(privilegeTimer);
      adminRealtimeHub.unsubscribe(subscriberId);
    });
  });

  app.get('/api/admin/scripts', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
    try {
      const scripts = await havenStore.getAllScripts();
      res.json({ scripts });
    } catch {
      res.status(500).json({ error: 'Unable to fetch scripts' });
    }
  });

  app.get('/api/admin/scripts/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const id = String(req.params.id || '').trim();
      if (!validateScriptId(id)) {
        res.status(400).json({ error: 'Invalid script ID format' });
        return;
      }
      const script = await havenStore.getScriptById(id);
      if (!script) {
        res.status(404).json({ error: 'Script not found' });
        return;
      }
      res.json({ script });
    } catch {
      res.status(500).json({ error: 'Unable to load script source' });
    }
  });

  app.post(
    '/api/admin/scripts',
    requireAdmin,
    adminScriptJsonParser,
    noSqlSanitizerMiddleware,
    async (req: AuthenticatedRequest, res: Response) => {
    try {
      const slug = sanitizeSlug(String(req.body?.slug || ''));
      const slugCheck = validateSlug(slug);
      if (!slugCheck.valid) {
        res.status(400).json({ error: slugCheck.error });
        return;
      }

      const title = String(req.body?.title || '').trim();
      const titleEn = String(req.body?.titleEn || title).trim();
      const gameName = String(req.body?.gameName || '').trim();
      const version = String(req.body?.version || '1.0.0').trim();
      const description = String(req.body?.description || '').trim();
      const descriptionEn = String(req.body?.descriptionEn || description).trim();
      const code = String(req.body?.code || '');
      const category = isValidCategory(req.body?.category)
        ? req.body.category
        : 'universal';
      const status = isValidStatus(req.body?.status) ? req.body.status : 'active';
      const visibility = isValidVisibility(req.body?.visibility)
        ? req.body.visibility
        : 'public';
      const protectionMode: ScriptProtectionMode = isValidProtectionMode(
        req.body?.protectionMode
      )
        ? req.body.protectionMode
        : 'shield';
      const coverKey = isValidCoverKey(req.body?.coverKey)
        ? req.body.coverKey
        : 'universal';
      const customCoverUrl = String(req.body?.customCoverUrl || '').trim();
      if (customCoverUrl && !isSafeHttpImageUrl(customCoverUrl)) {
        res.status(400).json({ error: 'Custom cover URL must start with https://' });
        return;
      }

      if (!title || title.length > 100) {
        res.status(400).json({ error: 'Script title is required (max 100 chars)' });
        return;
      }
      if (!gameName || gameName.length > 80) {
        res.status(400).json({ error: 'Game name is required (max 80 chars)' });
        return;
      }
      if (!code.trim()) {
        res.status(400).json({ error: 'Lua script code is required' });
        return;
      }
      if (code.length > 20_000_000) {
        res.status(413).json({ error: 'Lua script exceeds the 20 MB source limit.' });
        return;
      }

      const allowedPlaceIds = parsePlaceIds(req.body?.allowedPlaceIds);

      const script = await havenStore.createScript({
        slug,
        title,
        titleEn: titleEn.slice(0, 100),
        gameName,
        category,
        version: version.slice(0, 24),
        status,
        visibility,
        protectionMode,
        allowedPlaceIds,
        description: (description || 'هذا السكربت محمي بنظام Haven Team.').slice(0, 500),
        descriptionEn: (
          descriptionEn || 'Protected by Haven Team.'
        ).slice(0, 500),
        coverKey,
        customCoverUrl: customCoverUrl || undefined,
        code,
        createdByDiscordId: req.authUser!.discordId,
      });

      res.status(201).json({ script });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to create script';
      res.status(400).json({ error: msg });
    }
  });

  app.put(
    '/api/admin/scripts/:id',
    requireAdmin,
    adminScriptJsonParser,
    noSqlSanitizerMiddleware,
    async (req: AuthenticatedRequest, res: Response) => {
    try {
      const id = String(req.params.id || '').trim();
      if (!validateScriptId(id)) {
        res.status(400).json({ error: 'Invalid script ID format' });
        return;
      }

      const updates: Record<string, unknown> = {};

      if (req.body?.slug !== undefined) {
        const slug = sanitizeSlug(String(req.body.slug));
        const slugCheck = validateSlug(slug);
        if (!slugCheck.valid) {
          res.status(400).json({ error: slugCheck.error });
          return;
        }
        updates.slug = slug;
      }
      if (req.body?.title !== undefined) {
        const title = String(req.body.title).trim();
        if (!title || title.length > 100) {
          res.status(400).json({ error: 'Invalid script title' });
          return;
        }
        updates.title = title;
      }
      if (req.body?.titleEn !== undefined) {
        updates.titleEn = String(req.body.titleEn).trim().slice(0, 100);
      }
      if (req.body?.gameName !== undefined) {
        updates.gameName = String(req.body.gameName).trim().slice(0, 80);
      }
      if (req.body?.version !== undefined) {
        updates.version = String(req.body.version).trim().slice(0, 24);
      }
      if (req.body?.description !== undefined) {
        updates.description = String(req.body.description).trim().slice(0, 500);
      }
      if (req.body?.descriptionEn !== undefined) {
        updates.descriptionEn = String(req.body.descriptionEn).trim().slice(0, 500);
      }
      if (req.body?.code !== undefined) {
        const code = String(req.body.code);
        if (!code.trim()) {
          res.status(400).json({ error: 'Lua script code is required' });
          return;
        }
        if (code.length > 20_000_000) {
          res.status(413).json({ error: 'Lua script exceeds the 20 MB source limit.' });
          return;
        }
        updates.code = code;
      }
      if (req.body?.customCoverUrl !== undefined) {
        const customCoverUrl = String(req.body.customCoverUrl || '').trim();
        if (customCoverUrl && !isSafeHttpImageUrl(customCoverUrl)) {
          res.status(400).json({ error: 'Custom cover URL must start with https://' });
          return;
        }
        updates.customCoverUrl = customCoverUrl || undefined;
      }
      if (isValidCategory(req.body?.category)) updates.category = req.body.category;
      if (isValidStatus(req.body?.status)) updates.status = req.body.status;
      if (isValidVisibility(req.body?.visibility)) updates.visibility = req.body.visibility;
      if (isValidProtectionMode(req.body?.protectionMode)) {
        updates.protectionMode = req.body.protectionMode;
      }
      if (req.body?.allowedPlaceIds !== undefined) {
        updates.allowedPlaceIds = parsePlaceIds(req.body.allowedPlaceIds);
      }
      if (isValidCoverKey(req.body?.coverKey)) updates.coverKey = req.body.coverKey;

      const updated = await havenStore.updateScript(id, updates);
      if (!updated) {
        res.status(404).json({ error: 'Script not found' });
        return;
      }
      if (updated.visibility === 'disabled' || updated.status === 'patched') {
        playerCommandBus.dispatchByScript(
          id,
          'revoke',
          'تم إيقاف السكربت من قبل الإدارة.'
        );
      }
      res.json({ script: updated });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to update script';
      res.status(400).json({ error: msg });
    }
  });

  app.delete('/api/admin/scripts/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '').trim();
    if (!validateScriptId(id)) {
      res.status(400).json({ error: 'Invalid script ID format' });
      return;
    }
    try {
      const removed = await havenStore.deleteScript(id);
      if (!removed) {
        res.status(404).json({ error: 'Script not found' });
        return;
      }
      playerCommandBus.dispatchByScript(
        id,
        'revoke',
        'تم إزالة السكربت من قبل الإدارة.'
      );
      res.json({ deleted: true });
    } catch {
      res.status(500).json({ error: 'Failed to delete script' });
    }
  });

  // EMERGENCY KILL SWITCH: Instantly disables script, marks patched, flags active sessions,
  // and kicks every connected player running that script in < 1 second.
  app.post(
    '/api/admin/scripts/:id/kill-switch',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!validateScriptId(id)) {
        res.status(400).json({ error: 'Invalid script ID format' });
        return;
      }
      const reason =
        sanitizeNotificationPart(req.body?.reason, 120) ||
        'تم إيقاف السكربت بشكل طارئ من قبل الإدارة.';
      try {
        const updated = await havenStore.updateScript(id, {
          visibility: 'disabled',
          status: 'patched',
        });
        if (!updated) {
          res.status(404).json({ error: 'Script not found' });
          return;
        }
        const flaggedSessions = await havenStore.kickAllSessionsForScript(id, reason);
        const kickedLiveCount = playerCommandBus.dispatchByScript(id, 'kick', reason);

        for (const sess of flaggedSessions) {
          adminRealtimeHub.broadcast('session:upsert', {
            session: sanitizeSessionForAdmin(sess),
          });
        }
        adminRealtimeHub.broadcast('script:changed', { id: updated.id, killSwitch: true });

        await recordHitAndBroadcast(
          updated.rawId,
          updated.slug,
          'Haven Admin',
          403,
          `KILL SWITCH: ${updated.title} — ${kickedLiveCount} live / ${flaggedSessions.length} active kicked`
        );

        res.json({
          script: updated,
          kickedLiveCount,
          flaggedSessionsCount: flaggedSessions.length,
        });
      } catch {
        res.status(500).json({ error: 'Failed to execute kill switch' });
      }
    }
  );

  // ACCESS KEYS (LUARMOR-STYLE WHITELIST KEYS + HWID LOCK)
  app.get('/api/admin/keys', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
    try {
      const keys = await havenStore.getAllKeys();
      res.json({ keys: keys.map(sanitizeKeyForAdmin) });
    } catch {
      res.status(500).json({ error: 'Unable to fetch access keys' });
    }
  });

  app.post('/api/admin/keys', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const rawScriptId = String(req.body?.scriptId || 'all').trim();
      const scriptId =
        rawScriptId === 'all' || validateScriptId(rawScriptId) ? rawScriptId : 'all';
      const note = String(req.body?.note || '').trim().slice(0, 80);

      const rawCustomKey =
        typeof req.body?.customKey === 'string' ? req.body.customKey.trim() : '';
      const customKeyCheck = validateCustomAccessKey(rawCustomKey);
      if (!customKeyCheck.valid) {
        res.status(400).json({ error: customKeyCheck.error || 'Invalid custom key format' });
        return;
      }

      const rawMaxUses = req.body?.maxUses;
      let maxUses: number | null = null;
      if (rawMaxUses !== null && rawMaxUses !== undefined && rawMaxUses !== '') {
        const parsed = Number(rawMaxUses);
        if (!Number.isInteger(parsed) || parsed < 1 || parsed > 100_000) {
          res.status(400).json({ error: 'maxUses must be an integer between 1 and 100000' });
          return;
        }
        maxUses = parsed;
      }

      const rawDays = req.body?.expiresInDays;
      let expiresAt: string | null = null;
      if (rawDays !== null && rawDays !== undefined && rawDays !== '') {
        const days = Number(rawDays);
        if (!Number.isFinite(days) || days < 1 || days > 3650) {
          res.status(400).json({ error: 'expiresInDays must be between 1 and 3650' });
          return;
        }
        expiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
      }

      const keyEntry = await havenStore.createKey({
        scriptId,
        note,
        maxUses,
        expiresAt,
        createdByDiscordId: req.authUser!.discordId,
        customKey: customKeyCheck.normalized || undefined,
      });

      res.status(201).json({ key: sanitizeKeyForAdmin(keyEntry) });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to create access key';
      const status = message.toLowerCase().includes('already exists') ? 409 : 400;
      res.status(status).json({ error: message });
    }
  });

  app.patch('/api/admin/keys/:id/toggle', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '').trim();
    if (!/^key_[a-f0-9]{12}$/.test(id)) {
      res.status(400).json({ error: 'Invalid key ID format' });
      return;
    }
    try {
      const updated = await havenStore.toggleKeyActive(id);
      if (!updated) {
        res.status(404).json({ error: 'Key not found' });
        return;
      }
      if (!updated.active) {
        playerCommandBus.dispatchByKey(
          id,
          'revoke',
          'تم تعطيل المفتاح من قبل الإدارة.'
        );
      }
      res.json({ key: sanitizeKeyForAdmin(updated) });
    } catch {
      res.status(500).json({ error: 'Failed to update key' });
    }
  });

  app.patch(
    '/api/admin/keys/:id/pause',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!/^key_[a-f0-9]{12}$/.test(id)) {
        res.status(400).json({ error: 'Invalid key ID format' });
        return;
      }
      try {
        const updated = await havenStore.toggleKeyPaused(id);
        if (!updated) {
          res.status(404).json({ error: 'Key not found' });
          return;
        }
        if (updated.paused) {
          playerCommandBus.dispatchByKey(
            id,
            'revoke',
            'تم تجميد المفتاح مؤقتاً من قبل الإدارة.'
          );
        }
        res.json({ key: sanitizeKeyForAdmin(updated) });
      } catch {
        res.status(500).json({ error: 'Failed to pause/resume key' });
      }
    }
  );

  app.post(
    '/api/admin/keys/:id/extend',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!/^key_[a-f0-9]{12}$/.test(id)) {
        res.status(400).json({ error: 'Invalid key ID format' });
        return;
      }
      const days = Number(req.body?.days);
      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        res.status(400).json({ error: 'days must be an integer between 1 and 3650' });
        return;
      }
      try {
        const updated = await havenStore.extendKeyExpiry(id, days);
        if (!updated) {
          res.status(404).json({ error: 'Key not found' });
          return;
        }
        res.json({ key: sanitizeKeyForAdmin(updated) });
      } catch {
        res.status(500).json({ error: 'Failed to extend key duration' });
      }
    }
  );

  app.post('/api/admin/keys/:id/reset-hwid', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '').trim();
    if (!/^key_[a-f0-9]{12}$/.test(id)) {
      res.status(400).json({ error: 'Invalid key ID format' });
      return;
    }
    try {
      const updated = await havenStore.resetKeyHwid(id);
      if (!updated) {
        res.status(404).json({ error: 'Key not found' });
        return;
      }
      playerCommandBus.dispatchByKey(
        id,
        'revoke',
        'تمت إعادة ضبط ربط الجهاز من قبل الإدارة.'
      );
      res.json({ key: sanitizeKeyForAdmin(updated) });
    } catch {
      res.status(500).json({ error: 'Failed to reset key HWID' });
    }
  });

  app.delete('/api/admin/keys/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '').trim();
    if (!/^key_[a-f0-9]{12}$/.test(id)) {
      res.status(400).json({ error: 'Invalid key ID format' });
      return;
    }
    try {
      const removed = await havenStore.deleteKey(id);
      if (!removed) {
        res.status(404).json({ error: 'Key not found' });
        return;
      }
      playerCommandBus.dispatchByKey(
        id,
        'revoke',
        'تم حذف المفتاح من قبل الإدارة.'
      );
      res.json({ deleted: true });
    } catch {
      res.status(500).json({ error: 'Failed to delete key' });
    }
  });

  app.get('/api/admin/admins', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
    try {
      const admins = await havenStore.getAllAdmins();
      res.json({ admins });
    } catch {
      res.status(500).json({ error: 'Unable to fetch admins list' });
    }
  });

  app.post('/api/admin/admins', requireOwner, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const discordId = normalizeDiscordIdInput(req.body?.discordId);
      const label = String(req.body?.label || '').trim().slice(0, 64);
      const role: AdminRole = isValidAdminRole(req.body?.role) ? req.body.role : 'admin';

      const idCheck = validateDiscordId(discordId);
      if (!idCheck.valid) {
        res.status(400).json({ error: idCheck.error });
        return;
      }

      const entry = await havenStore.addAdmin(discordId, label, role);
      res.status(201).json({ admin: entry });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to add admin';
      res.status(400).json({ error: msg });
    }
  });

  app.patch(
    '/api/admin/admins/:discordId',
    requireOwner,
    async (req: AuthenticatedRequest, res: Response) => {
      try {
        const discordId = normalizeDiscordIdInput(req.params.discordId);
        if (!validateDiscordId(discordId).valid) {
          res.status(400).json({ error: 'Invalid Discord Snowflake ID' });
          return;
        }
        if (!isValidAdminRole(req.body?.role)) {
          res.status(400).json({ error: 'Role must be either "admin" or "owner"' });
          return;
        }
        const nextRole: AdminRole = req.body.role;
        if (
          req.authUser?.discordId === discordId &&
          nextRole !== 'owner' &&
          !havenStore.getEnvAdminIds().includes(discordId)
        ) {
          res.status(400).json({
            error: 'You cannot demote your own owner privileges',
          });
          return;
        }
        const updated = await havenStore.updateAdminRole(discordId, nextRole);
        if (!updated) {
          res.status(404).json({ error: 'Admin Discord ID not found' });
          return;
        }
        res.json({ admin: updated });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to update admin role';
        res.status(400).json({ error: msg });
      }
    }
  );

  app.delete(
    '/api/admin/admins/:discordId',
    requireOwner,
    async (req: AuthenticatedRequest, res: Response) => {
      try {
        const discordId = normalizeDiscordIdInput(req.params.discordId);
        if (!validateDiscordId(discordId).valid) {
          res.status(400).json({ error: 'Invalid Discord Snowflake ID' });
          return;
        }
        if (req.authUser?.discordId === discordId) {
          res.status(400).json({ error: 'You cannot remove your own account' });
          return;
        }
        const removed = await havenStore.removeAdmin(discordId);
        if (!removed) {
          res.status(404).json({ error: 'Admin Discord ID not found' });
          return;
        }
        // Immediately disconnect any active admin dashboard streams for this revoked Discord ID
        adminRealtimeHub.revokeDiscordAdmin(
          discordId,
          'Admin privileges were revoked by the owner.'
        );
        res.json({ deleted: true });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Failed to remove admin';
        res.status(400).json({ error: msg });
      }
    }
  );

  app.get('/api/admin/logs', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const rawLimit = Number(req.query.limit || 500);
      const limit = Number.isFinite(rawLimit) ? rawLimit : 500;
      const { logs, totalCount } = await havenStore.getLogs(limit);
      res.json({ logs, totalCount });
    } catch {
      res.status(500).json({ error: 'Unable to fetch access logs' });
    }
  });

  app.delete('/api/admin/logs', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const rawMode = String(req.query.mode || req.body?.mode || '').trim();
      const mode: 'all' | 'blocked' | 'older' =
        rawMode === 'all' || rawMode === 'blocked' ? rawMode : 'older';
      const rawDays = Number(req.query.olderThanDays || req.body?.olderThanDays || 7);
      const olderThanDays = Number.isFinite(rawDays) ? rawDays : 7;

      const deletedCount = await havenStore.deleteLogs({ mode, olderThanDays });
      adminRealtimeHub.broadcast('logs:cleared', { mode, deletedCount });
      res.json({ deletedCount });
    } catch {
      res.status(500).json({ error: 'Failed to clear logs' });
    }
  });

  app.delete('/api/admin/logs/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '').trim();
    if (!/^log_[a-f0-9]{10}$/.test(id)) {
      res.status(400).json({ error: 'Invalid log ID format' });
      return;
    }
    try {
      const deleted = await havenStore.deleteLogById(id);
      if (!deleted) {
        res.status(404).json({ error: 'Log entry not found' });
        return;
      }
      adminRealtimeHub.broadcast('logs:cleared', { mode: 'single', id });
      res.json({ deleted: true });
    } catch {
      res.status(500).json({ error: 'Failed to delete log entry' });
    }
  });

  // LIVE PLAYER SESSIONS, SUSPICIOUS ACCOUNTS & BAN CONTROL CENTER
  app.get('/api/admin/sessions', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
    try {
      const [sessions, bans, suspicious] = await Promise.all([
        havenStore.getPlayerSessions(200),
        havenStore.getAllBans(),
        havenStore.getSuspiciousPlayers(200),
      ]);
      res.json({
        sessions: sessions.map(sanitizeSessionForAdmin),
        bans: bans.map(sanitizeBanForAdmin),
        suspicious: suspicious.map(sanitizeSuspiciousForAdmin),
      });
    } catch {
      res.status(500).json({ error: 'Unable to fetch player sessions' });
    }
  });

  app.get('/api/admin/suspicious', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
    try {
      const suspicious = await havenStore.getSuspiciousPlayers(200);
      res.json({ suspicious: suspicious.map(sanitizeSuspiciousForAdmin) });
    } catch {
      res.status(500).json({ error: 'Unable to fetch suspicious accounts' });
    }
  });

  app.delete(
    '/api/admin/suspicious/:id',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!/^sus_[a-f0-9]{12}$/.test(id)) {
        res.status(400).json({ error: 'Invalid suspicious record ID format' });
        return;
      }
      try {
        const deleted = await havenStore.deleteSuspiciousPlayer(id);
        if (!deleted) {
          res.status(404).json({ error: 'Suspicious record not found' });
          return;
        }
        adminRealtimeHub.broadcast('suspicious:deleted', { id });
        res.json({ deleted: true });
      } catch {
        res.status(500).json({ error: 'Failed to delete suspicious record' });
      }
    }
  );

  app.delete(
    '/api/admin/suspicious',
    requireAdmin,
    async (_req: AuthenticatedRequest, res: Response) => {
      try {
        const deletedCount = await havenStore.clearSuspiciousPlayers();
        adminRealtimeHub.broadcast('suspicious:deleted', { all: true });
        res.json({ deletedCount });
      } catch {
        res.status(500).json({ error: 'Failed to clear suspicious records' });
      }
    }
  );

  app.post(
    '/api/admin/sessions/:id/kick',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!/^ses_[a-f0-9]{12}$/.test(id)) {
        res.status(400).json({ error: 'Invalid session ID format' });
        return;
      }
      const reason =
        String(req.body?.reason || '').trim().slice(0, 120) ||
        'تم إيقاف الجلسة من قبل الإدارة.';
      try {
        const updated = await havenStore.kickPlayerSession(id, reason);
        if (!updated) {
          res.status(404).json({ error: 'Session not found' });
          return;
        }
        // Push instant kick command over live long-poll connection (<1s execution)
        playerCommandBus.dispatchBySession(id, 'kick', reason);

        const safeSession = sanitizeSessionForAdmin(updated);
        adminRealtimeHub.broadcast('session:upsert', { session: safeSession });
        res.json({ session: safeSession });
      } catch {
        res.status(500).json({ error: 'Failed to stop player session' });
      }
    }
  );

  // IN-GAME NOTIFICATION TO A SINGLE PLAYER (NO KICK)
  app.post(
    '/api/admin/sessions/:id/notify',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!/^ses_[a-f0-9]{12}$/.test(id)) {
        res.status(400).json({ error: 'Invalid session ID format' });
        return;
      }
      const title = sanitizeNotificationPart(req.body?.title, 60, true) || 'Haven hub';
      const message = sanitizeNotificationPart(req.body?.message, 240, false);
      if (!message) {
        res.status(400).json({ error: 'Notification message is required' });
        return;
      }
      try {
        const session = await havenStore.getPlayerSessionById(id);
        if (!session) {
          res.status(404).json({ error: 'Session not found' });
          return;
        }
        const delivery = playerCommandBus.dispatchNotifyToSession(id, title, message);
        res.json({
          deliveredLive: delivery.deliveredLive,
          queued: delivery.queued,
          title,
          message,
        });
      } catch {
        res.status(500).json({ error: 'Failed to send in-game notification' });
      }
    }
  );

  // IN-GAME BROADCAST TO ALL CONNECTED PLAYERS (OR SPECIFIC SCRIPT, NO KICK)
  app.post(
    '/api/admin/broadcast',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const rawScriptId = String(req.body?.scriptId || 'all').trim();
      const scriptId =
        rawScriptId === 'all' || validateScriptId(rawScriptId) ? rawScriptId : null;
      if (!scriptId) {
        res.status(400).json({ error: 'Invalid scriptId scope' });
        return;
      }
      const title = sanitizeNotificationPart(req.body?.title, 60, true) || 'Haven hub';
      const message = sanitizeNotificationPart(req.body?.message, 240, false);
      if (!message) {
        res.status(400).json({ error: 'Broadcast message is required' });
        return;
      }
      try {
        const allSessions = await havenStore.getPlayerSessions(200);
        const now = Date.now();
        const fallbackSessionIds = allSessions
          .filter(
            (s) =>
              isPlayerSessionOnline(s, now) &&
              (scriptId === 'all' || s.scriptId === scriptId)
          )
          .map((s) => s.id);

        const result = playerCommandBus.dispatchBroadcast({
          scriptId,
          title,
          message,
          fallbackSessionIds,
        });

        await recordHitAndBroadcast(
          'broadcast',
          scriptId === 'all' ? 'all' : scriptId,
          'Haven Admin',
          200,
          `In-Game Broadcast (${result.deliveredLiveCount + result.queuedCount}): [${title}] ${message}`
        );

        res.json({
          deliveredLiveCount: result.deliveredLiveCount,
          queuedCount: result.queuedCount,
          totalTargeted: result.deliveredLiveCount + result.queuedCount,
        });
      } catch {
        res.status(500).json({ error: 'Failed to broadcast in-game notification' });
      }
    }
  );

  // SAFE BATCH ROBLOX AVATAR PROXY (STRICTLY thumbnails.roblox.com -> *.rbxcdn.com)
  app.get(
    '/api/admin/roblox-avatars',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const rawIds = typeof req.query.ids === 'string' ? req.query.ids : '';
      const uniqueIds: string[] = [];
      const seen = new Set<string>();
      for (const token of rawIds.split(',')) {
        const cleaned = token.trim();
        if (validateRobloxUserId(cleaned) && cleaned !== '0' && !seen.has(cleaned)) {
          seen.add(cleaned);
          uniqueIds.push(cleaned);
          if (uniqueIds.length >= 50) break;
        }
      }

      if (uniqueIds.length === 0) {
        res.json({ avatars: {} });
        return;
      }

      try {
        const avatars = await fetchRobloxAvatarsBatch(uniqueIds);
        res.setHeader('Cache-Control', 'private, max-age=300');
        res.json({ avatars });
      } catch {
        res.json({ avatars: {} });
      }
    }
  );

  app.delete(
    '/api/admin/sessions/:id',
    requireAdmin,
    async (req: AuthenticatedRequest, res: Response) => {
      const id = String(req.params.id || '').trim();
      if (!/^ses_[a-f0-9]{12}$/.test(id)) {
        res.status(400).json({ error: 'Invalid session ID format' });
        return;
      }
      try {
        const deleted = await havenStore.deletePlayerSession(id);
        if (!deleted) {
          res.status(404).json({ error: 'Session not found' });
          return;
        }
        adminRealtimeHub.broadcast('session:deleted', { id });
        res.json({ deleted: true });
      } catch {
        res.status(500).json({ error: 'Failed to delete session' });
      }
    }
  );

  app.post('/api/admin/bans', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const sessionId = String(req.body?.sessionId || '').trim();
      const rawScriptId = String(req.body?.scriptId || 'all').trim();
      const scriptId =
        rawScriptId === 'all' || validateScriptId(rawScriptId) ? rawScriptId : 'all';
      const reason =
        String(req.body?.reason || '').trim().slice(0, 140) ||
        'Banned from Haven Team scripts.';

      let robloxUserId = String(req.body?.robloxUserId || '').trim();
      let username = sanitizePlayerDisplay(req.body?.username, 48);
      let displayName = sanitizePlayerDisplay(req.body?.displayName, 48);
      let deviceHash: string | null = null;
      let devicePreview: string | null = null;

      if (sessionId) {
        if (!/^ses_[a-f0-9]{12}$/.test(sessionId)) {
          res.status(400).json({ error: 'Invalid session ID format' });
          return;
        }
        const session = await havenStore.getPlayerSessionById(sessionId);
        if (!session) {
          res.status(404).json({ error: 'Player session not found' });
          return;
        }
        robloxUserId = session.robloxUserId;
        username = session.username;
        displayName = session.displayName;
        deviceHash = session.deviceHash || null;
        devicePreview = session.devicePreview || null;
      } else {
        if (!validateRobloxUserId(robloxUserId) || robloxUserId === '0') {
          res.status(400).json({ error: 'Valid Roblox User ID is required' });
          return;
        }
        if (!username) username = `User_${robloxUserId}`;
        if (!displayName) displayName = username;
      }

      const ban = await havenStore.banPlayer({
        robloxUserId,
        username,
        displayName,
        deviceHash,
        devicePreview,
        scriptId,
        reason,
        bannedByDiscordId: req.authUser!.discordId,
      });

      // Immediately kick any running Roblox sessions matching this player or device (<1s!)
      if (sessionId) {
        playerCommandBus.dispatchBySession(sessionId, 'kick', reason);
      }
      playerCommandBus.dispatchByUserOrDevice(
        { robloxUserId, deviceHash, scriptId },
        'kick',
        reason
      );

      const safeBan = sanitizeBanForAdmin(ban);
      adminRealtimeHub.broadcast('ban:created', { ban: safeBan });
      res.status(201).json({ ban: safeBan });
    } catch {
      res.status(500).json({ error: 'Failed to ban player' });
    }
  });

  app.delete('/api/admin/bans/:id', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    const id = String(req.params.id || '').trim();
    if (!/^ban_[a-f0-9]{12}$/.test(id)) {
      res.status(400).json({ error: 'Invalid ban ID format' });
      return;
    }
    try {
      const removed = await havenStore.unbanPlayer(id);
      if (!removed) {
        res.status(404).json({ error: 'Ban record not found' });
        return;
      }
      adminRealtimeHub.broadcast('ban:deleted', { id });
      res.json({ deleted: true });
    } catch {
      res.status(500).json({ error: 'Failed to unban player' });
    }
  });

  app.get('/api/admin/announcement', requireAdmin, async (_req: AuthenticatedRequest, res: Response) => {
    try {
      const announcement = await havenStore.getAnnouncement();
      res.json({ announcement });
    } catch {
      res.status(500).json({ error: 'Unable to fetch announcement settings' });
    }
  });

  app.put('/api/admin/announcement', requireAdmin, async (req: AuthenticatedRequest, res: Response) => {
    try {
      const enabled = Boolean(req.body?.enabled);
      const tone = isValidAnnouncementTone(req.body?.tone) ? req.body.tone : 'update';
      const messageAr = String(req.body?.messageAr || '').trim().slice(0, 200);
      const messageEn = String(req.body?.messageEn || '').trim().slice(0, 200);
      const linkLabelAr = String(req.body?.linkLabelAr || '').trim().slice(0, 40);
      const linkLabelEn = String(req.body?.linkLabelEn || '').trim().slice(0, 40);
      const linkUrl = String(req.body?.linkUrl || '').trim().slice(0, 256);

      if (enabled && !messageAr && !messageEn) {
        res.status(400).json({ error: 'Announcement message is required when enabled' });
        return;
      }
      if (linkUrl && !isSafeAnnouncementUrl(linkUrl)) {
        res.status(400).json({
          error: 'Link URL must be a safe anchor (e.g. #catalog) or public https:// URL',
        });
        return;
      }

      const announcement = await havenStore.saveAnnouncement({
        enabled,
        tone,
        messageAr: messageAr || messageEn,
        messageEn: messageEn || messageAr,
        linkLabelAr: linkLabelAr || undefined,
        linkLabelEn: linkLabelEn || undefined,
        linkUrl: linkUrl || undefined,
      });

      res.json({ announcement });
    } catch {
      res.status(500).json({ error: 'Failed to update announcement settings' });
    }
  });

  // Catch-all 404/403 guards so invalid /loader, /v1, /raw, or /api paths never fall through to SPA HTML
  app.use(['/loader', '/raw', '/v1'], (req: Request, res: Response) => {
    if (rejectIfFirewallBanned(req, res)) return;
    const inspection = inspectDeliveryClient(req.headers);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (inspection.isBrowser) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.status(403).send(renderBlockedBrowserHtml());
      return;
    }
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.status(404).send('-- [Haven Team] HTTP 404 Not Found.\n');
  });

  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  // =========================================================================
  // 5. VITE MIDDLEWARE (DEV) / STATIC DIST (PRODUCTION)
  // =========================================================================
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req: Request, res: Response, next: NextFunction) => {
      if (
        req.path.startsWith('/api/') ||
        req.path.startsWith('/raw/') ||
        req.path.startsWith('/loader/') ||
        req.path.startsWith('/v1/')
      ) {
        next();
        return;
      }
      const indexFile = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  // Hardened global error handler — never leaks stack traces or internal file paths
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const status =
      typeof err === 'object' &&
      err !== null &&
      'status' in err &&
      typeof (err as { status?: unknown }).status === 'number'
        ? (err as { status: number }).status
        : 500;
    if (status === 400 || status === 413) {
      res.status(status).json({ error: 'Invalid or oversized request payload' });
      return;
    }
    res.status(500).json({ error: 'Internal server error' });
  });

  // Periodic sweeper for expired unredeemed Stage-1 tickets (detects print(game:HttpGet(...)) / dumpers)
  const dumpSweeper = setInterval(() => {
    const expired = stage1DumpTracker.collectExpired(Date.now());
    for (const info of expired) {
      const strike = shieldFirewall.recordStrike(info.clientIp, 1);
      void (async () => {
        try {
          const { entry, updatedSession } = await havenStore.recordSuspiciousActivity({
            robloxUserId: '0',
            username: 'Stage1-Dumper',
            displayName: `Stage1-Dumper (${info.executor})`,
            scriptId: info.scriptId,
            rawId: info.rawId,
            scriptTitle: info.scriptTitle,
            gameName: info.gameName,
            placeId: '0',
            jobId: '',
            executor: info.executor,
            devicePreview: info.devicePreview,
            deviceHash: info.deviceHash,
            reason: 'STAGE1_UNEXECUTED_DUMP',
          });
          adminRealtimeHub.broadcast('suspicious:upsert', {
            suspicious: sanitizeSuspiciousForAdmin(entry),
          });
          if (updatedSession) {
            adminRealtimeHub.broadcast('session:upsert', {
              session: sanitizeSessionForAdmin(updatedSession),
            });
          }
          if (info.deviceHash) {
            playerCommandBus.dispatchByUserOrDevice(
              { robloxUserId: '0', deviceHash: info.deviceHash, scriptId: 'all' },
              'kick',
              EXTRACTION_KICK_MESSAGE_AR
            );
          }
          await recordHitAndBroadcast(
            info.rawId,
            info.slug,
            info.executor || 'Roblox Executor',
            403,
            `SUSPICIOUS (${info.executor}): STAGE1_UNEXECUTED_DUMP${strike.bannedNow ? ' (IP AUTO-BANNED)' : ''}`
          );
        } catch {
          // Best-effort background telemetry
        }
      })();
    }
  }, 10_000);
  dumpSweeper.unref();

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`Haven hub server listening on http://0.0.0.0:${PORT}`);
  });

  // Render load balancer recommended keep-alive timeouts (prevents intermittent 502s)
  server.keepAliveTimeout = 120_000;
  server.headersTimeout = 125_000;
}

startServer().catch((err) => {
  console.error('Failed to start Haven hub server:', err);
  process.exit(1);
});
