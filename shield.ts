import crypto from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import {
  sanitizeExecutorName,
  type ScriptProtectionMode,
} from './havenLogic.ts';

const SHIELD_SECRET =
  process.env.SESSION_SECRET ||
  process.env.SHIELD_SECRET ||
  crypto.randomBytes(32).toString('hex');

const TICKET_TTL_MS = 45_000; // 45-second single-use ticket window (safe on mobile/high-latency & auto-rejoin loads)
const IP_BAN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const IP_BAN_DURATION_MS = 30 * 60 * 1000; // 30 minutes ban
const IP_STRIKE_LIMIT = 5;

export const EXTRACTION_KICK_MESSAGE_AR =
  'تم طردك بسبب محاولة استخراج السكربت';

export interface TicketPayload {
  nonce: string;
  rawId: string;
  slug: string;
  ipHash: string;
  uaHash: string;
  challenge: string;
  mul: number;
  add: number;
  exp: number;
}

export interface HeartbeatSessionPayload {
  sessionId: string;
  scriptId: string;
  rawId: string;
  keyId: string | null;
  hwidHash: string;
  robloxUserId: string;
  exp: number;
}

const HEARTBEAT_TTL_MS = 12 * 60 * 60 * 1000; // 12-hour live session window
const MAX_SHIELD_MAP_ENTRIES = 10_000;

// Single-use nonce registry so Stage-2 payload URLs can NEVER be replayed
const consumedTicketNonces = new Map<string, number>();

function pruneConsumedTickets(now: number): void {
  for (const [nonce, exp] of consumedTicketNonces.entries()) {
    if (exp <= now) {
      consumedTicketNonces.delete(nonce);
    }
  }
  while (consumedTicketNonces.size >= MAX_SHIELD_MAP_ENTRIES) {
    const oldest = consumedTicketNonces.keys().next().value;
    if (!oldest) break;
    consumedTicketNonces.delete(oldest);
  }
}

export function normalizeClientIp(ip: string): string {
  const trimmed = String(ip || '').trim().toLowerCase();
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice(7);
  }
  return trimmed;
}

/**
 * Automated IP Strike Firewall:
 * Automatically bans clients that repeatedly trigger tamper, HWID mismatch,
 * replay, or scraper blocks.
 */
export class ShieldFirewall {
  private readonly strikes = new Map<
    string,
    { count: number; windowEndsAt: number; bannedUntil: number }
  >();
  private readonly strikeLimit: number;
  private readonly windowMs: number;
  private readonly banDurationMs: number;
  private readonly maxEntries: number;
  private lastPrune = Date.now();

  constructor(
    strikeLimit = IP_STRIKE_LIMIT,
    windowMs = IP_BAN_WINDOW_MS,
    banDurationMs = IP_BAN_DURATION_MS,
    maxEntries = MAX_SHIELD_MAP_ENTRIES
  ) {
    this.strikeLimit = strikeLimit;
    this.windowMs = windowMs;
    this.banDurationMs = banDurationMs;
    this.maxEntries = maxEntries;
  }

  private prune(now: number): void {
    if (now - this.lastPrune < 60_000 && this.strikes.size < this.maxEntries) {
      return;
    }
    for (const [k, entry] of this.strikes.entries()) {
      if (entry.bannedUntil <= now && entry.windowEndsAt <= now) {
        this.strikes.delete(k);
      }
    }
    while (this.strikes.size >= this.maxEntries) {
      const oldest = this.strikes.keys().next().value;
      if (!oldest) break;
      this.strikes.delete(oldest);
    }
    this.lastPrune = now;
  }

  isBanned(ip: string, now = Date.now()): { banned: boolean; retryAfterSeconds: number } {
    this.prune(now);
    const key = hashClientIp(ip);
    const entry = this.strikes.get(key);
    if (!entry) return { banned: false, retryAfterSeconds: 0 };
    if (entry.bannedUntil > now) {
      return {
        banned: true,
        retryAfterSeconds: Math.max(1, Math.ceil((entry.bannedUntil - now) / 1000)),
      };
    }
    if (entry.windowEndsAt <= now) {
      this.strikes.delete(key);
    }
    return { banned: false, retryAfterSeconds: 0 };
  }

  recordStrike(
    ip: string,
    weight = 1,
    now = Date.now()
  ): { strikes: number; bannedNow: boolean } {
    this.prune(now);
    const key = hashClientIp(ip);
    const current = this.strikes.get(key);

    if (!current || current.windowEndsAt <= now) {
      const nextCount = weight;
      const bannedUntil = nextCount >= this.strikeLimit ? now + this.banDurationMs : 0;
      this.strikes.set(key, {
        count: nextCount,
        windowEndsAt: now + this.windowMs,
        bannedUntil,
      });
      return { strikes: nextCount, bannedNow: bannedUntil > now };
    }

    current.count += weight;
    if (current.count >= this.strikeLimit && current.bannedUntil <= now) {
      current.bannedUntil = now + this.banDurationMs;
      return { strikes: current.count, bannedNow: true };
    }
    return { strikes: current.count, bannedNow: current.bannedUntil > now };
  }
}

export const shieldFirewall = new ShieldFirewall();

export interface PendingStage1TicketInfo {
  nonce: string;
  rawId: string;
  slug: string;
  scriptId: string;
  scriptTitle: string;
  gameName: string;
  clientIp: string;
  ipHash: string;
  executor: string;
  deviceHash: string | null;
  devicePreview: string;
  issuedAt: number;
  expiresAt: number;
}

/**
 * Detects unexecuted Stage-1 fetches (e.g. `print(game:HttpGet(...))`, `writefile`,
 * `setclipboard`, or external HTTP dumpers) where the client downloads Stage 1
 * but NEVER executes it to redeem the single-use ticket at /v1/payload.
 */
export class Stage1DumpTracker {
  private readonly pending = new Map<string, PendingStage1TicketInfo>();
  private readonly maxEntries: number;

  constructor(maxEntries = MAX_SHIELD_MAP_ENTRIES) {
    this.maxEntries = maxEntries;
  }

  track(
    info: Omit<PendingStage1TicketInfo, 'ipHash'>,
    now = Date.now()
  ): { priorUnredeemedCount: number } {
    const ipHash = hashClientIp(info.clientIp);
    let priorUnredeemedCount = 0;
    for (const existing of this.pending.values()) {
      if (existing.ipHash === ipHash && now - existing.issuedAt >= 3_000) {
        priorUnredeemedCount++;
      }
    }
    while (this.pending.size >= this.maxEntries) {
      const oldest = this.pending.keys().next().value;
      if (!oldest) break;
      this.pending.delete(oldest);
    }
    this.pending.set(info.nonce, { ...info, ipHash });
    return { priorUnredeemedCount };
  }

  resolve(nonce: string): boolean {
    return this.pending.delete(nonce);
  }

  collectExpired(now = Date.now()): PendingStage1TicketInfo[] {
    const expired: PendingStage1TicketInfo[] = [];
    for (const [nonce, info] of this.pending.entries()) {
      if (info.expiresAt <= now) {
        this.pending.delete(nonce);
        expired.push(info);
      }
    }
    return expired;
  }

  size(): number {
    return this.pending.size;
  }
}

export const stage1DumpTracker = new Stage1DumpTracker();

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(input: string): string {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
}

function signShield(data: string): string {
  return base64UrlEncode(
    crypto.createHmac('sha256', SHIELD_SECRET).update(data).digest()
  );
}

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashClientIp(ip: string): string {
  return crypto
    .createHmac('sha256', SHIELD_SECRET)
    .update(`ip:${normalizeClientIp(ip)}`)
    .digest('hex')
    .slice(0, 24);
}

export function hashClientUaFamily(userAgent: string | string[] | undefined): string {
  const family = extractExecutorLabel(userAgent).toLowerCase();
  return crypto
    .createHmac('sha256', SHIELD_SECRET)
    .update(`ua:${family}`)
    .digest('hex')
    .slice(0, 20);
}

const EXECUTOR_HWID_HEADERS = [
  'syn-fingerprint',
  'wave-fingerprint',
  'delta-fingerprint',
  'flux-fingerprint',
  'krnl-hwid',
  'solara-fingerprint',
  'electron-fingerprint',
  'swift-fingerprint',
  'awp-fingerprint',
  'xeno-fingerprint',
  'codex-fingerprint',
  'hydrogen-fingerprint',
  'macsploit-fingerprint',
  'seliware-fingerprint',
  'velocity-fingerprint',
  'x-executor-hwid',
  'fingerprint',
  'hwid',
];

/**
 * Extracts hardware fingerprint from executor HTTP headers and/or Roblox
 * RbxAnalyticsService:GetClientId(), producing a privacy-preserving HMAC hash
 * and short display preview for the Admin Panel.
 */
export function resolveHardwareIdentity(
  headers: IncomingHttpHeaders,
  clientAnalyticsId?: string
): { rawCombined: string; hwidHash: string; preview: string } | null {
  let headerHwid = '';
  for (const name of EXECUTOR_HWID_HEADERS) {
    const val = headers[name];
    if (typeof val === 'string' && val.trim().length >= 6) {
      headerHwid = val.trim().slice(0, 128);
      break;
    }
  }

  const cleanClientId = String(clientAnalyticsId || '').trim().slice(0, 128);
  if (!headerHwid && cleanClientId.length < 8) {
    return null;
  }

  const rawCombined = `${headerHwid || 'no-hdr'}::${cleanClientId || 'no-rbx'}`;
  const hwidHash = crypto
    .createHmac('sha256', SHIELD_SECRET)
    .update(`hwid:${rawCombined}`)
    .digest('hex');

  const preview = `HWD-${hwidHash.slice(0, 8).toUpperCase()}`;
  return { rawCombined, hwidHash, preview };
}

/**
 * Deterministic Luau-compatible rolling hash proof computed by Stage-1 inside
 * Roblox and verified server-side on Stage-2 (blocks raw URL grabbing & tampering).
 */
export function computeClientProof(
  challenge: string,
  hwidToken: string,
  placeId: string,
  mul: number,
  add: number
): string {
  const input = `${challenge}|${hwidToken}|${placeId}`;
  let acc = 2166136261 % 2147483647;
  for (let i = 0; i < input.length; i++) {
    acc = (acc * mul + input.charCodeAt(i) + add) % 2147483647;
  }
  return String(acc);
}

const KNOWN_EXECUTOR_SIGNATURES = [
  'roblox',
  'synapse',
  'krnl',
  'fluxus',
  'delta',
  'wave',
  'solara',
  'electron',
  'hydrogen',
  'codex',
  'arceus',
  'swift',
  'xeno',
  'awp',
  'valex',
  'bunni',
  'velocity',
  'seliware',
  'zenith',
  'sirhurt',
  'executor',
  'script-ware',
  'scriptware',
  'macsploit',
  'nihon',
  'cryptic',
  'argon',
  'volcano',
];

const BLOCKED_BOT_OR_CLI_SIGNATURES = [
  'curl/',
  'wget/',
  'python',
  'requests/',
  'urllib',
  'httpx',
  'aiohttp',
  'postman',
  'insomnia',
  'httpie',
  'node-fetch',
  'undici',
  'axios/',
  'got/',
  'go-http-client',
  'java/',
  'okhttp',
  'scrapy',
  'headlesschrome',
  'playwright',
  'puppeteer',
  'selenium',
  'discordbot',
  'telegrambot',
  'twitterbot',
  'slackbot',
  'facebookexternalhit',
  'googlebot',
  'bingbot',
  'ahrefs',
  'semrush',
  'powershell',
  'invoke-webrequest',
];

export interface ClientInspectionResult {
  allowed: boolean;
  isBrowser: boolean;
  reason: string;
}

export function inspectDeliveryClient(
  headers: IncomingHttpHeaders
): ClientInspectionResult {
  const uaRaw = String(headers['user-agent'] || '').trim();
  const ua = uaRaw.toLowerCase();
  const accept = String(headers['accept'] || '').toLowerCase();
  const secFetchMode = String(headers['sec-fetch-mode'] || '').toLowerCase();
  const secFetchDest = String(headers['sec-fetch-dest'] || '').toLowerCase();
  const secFetchUser = String(headers['sec-fetch-user'] || '').toLowerCase();
  const secChUa = String(headers['sec-ch-ua'] || '').toLowerCase();
  const upgradeInsecure = String(headers['upgrade-insecure-requests'] || '');

  const hasBrowserHeaders =
    Boolean(secFetchMode) ||
    Boolean(secFetchDest) ||
    Boolean(secFetchUser) ||
    Boolean(secChUa) ||
    upgradeInsecure === '1' ||
    accept.includes('text/html') ||
    accept.includes('application/xhtml+xml');

  const hasBrowserUa =
    ua.includes('mozilla/5.0') ||
    ua.includes('chrome/') ||
    ua.includes('safari/') ||
    ua.includes('firefox/') ||
    ua.includes('edg/') ||
    ua.includes('opera/') ||
    ua.includes('opr/');

  if (hasBrowserHeaders || hasBrowserUa) {
    return {
      allowed: false,
      isBrowser: true,
      reason: 'Direct browser access blocked',
    };
  }

  if (!ua) {
    return {
      allowed: false,
      isBrowser: false,
      reason: 'Missing client signature',
    };
  }

  for (const blocked of BLOCKED_BOT_OR_CLI_SIGNATURES) {
    if (ua.includes(blocked)) {
      return {
        allowed: false,
        isBrowser: false,
        reason: `Unauthorized CLI/bot client blocked (${blocked.replace('/', '')})`,
      };
    }
  }

  const matchesExecutor = KNOWN_EXECUTOR_SIGNATURES.some((sig) =>
    ua.includes(sig)
  );
  if (!matchesExecutor) {
    return {
      allowed: false,
      isBrowser: false,
      reason: 'Unrecognized non-Roblox HTTP client blocked',
    };
  }

  return {
    allowed: true,
    isBrowser: false,
    reason: 'Authorized Roblox executor',
  };
}

export function extractExecutorLabel(userAgent: string | string[] | undefined): string {
  const ua = String(Array.isArray(userAgent) ? userAgent[0] : userAgent || '').trim();
  const low = ua.toLowerCase();
  const named: [string, string][] = [
    ['delta', 'Delta'],
    ['wave', 'Wave'],
    ['solara', 'Solara'],
    ['codex', 'Codex'],
    ['arceus', 'Arceus X'],
    ['xeno', 'Xeno'],
    ['swift', 'Swift'],
    ['hydrogen', 'Hydrogen'],
    ['fluxus', 'Fluxus'],
    ['krnl', 'KRNL'],
    ['electron', 'Electron'],
    ['vegax', 'Vega X'],
    ['awp', 'AWP'],
    ['zenith', 'Zenith'],
    ['macsploit', 'MacSploit'],
    ['cryptic', 'Cryptic'],
    ['velocity', 'Velocity'],
    ['seliware', 'Seliware'],
    ['bunni', 'Bunni'],
    ['valex', 'Valex'],
    ['argon', 'Argon'],
    ['volcano', 'Volcano'],
    ['synapse', 'Synapse'],
    ['script-ware', 'Script-Ware'],
    ['scriptware', 'Script-Ware'],
    ['roblox', 'Roblox Executor'],
  ];
  for (const [needle, label] of named) {
    if (low.includes(needle)) return label;
  }
  return 'Roblox Executor';
}

const HEADER_TO_EXECUTOR_LABEL: [string, string][] = [
  ['delta-fingerprint', 'Delta'],
  ['wave-fingerprint', 'Wave'],
  ['solara-fingerprint', 'Solara'],
  ['flux-fingerprint', 'Fluxus'],
  ['krnl-hwid', 'KRNL'],
  ['codex-fingerprint', 'Codex'],
  ['swift-fingerprint', 'Swift'],
  ['awp-fingerprint', 'AWP'],
  ['xeno-fingerprint', 'Xeno'],
  ['hydrogen-fingerprint', 'Hydrogen'],
  ['macsploit-fingerprint', 'MacSploit'],
  ['seliware-fingerprint', 'Seliware'],
  ['velocity-fingerprint', 'Velocity'],
  ['syn-fingerprint', 'Synapse'],
  ['electron-fingerprint', 'Electron'],
];

/**
 * Resolves the real Roblox executor name (e.g. Delta, Wave, Solara, Xeno, Codex, Arceus X)
 * with priority:
 * 1. Client-reported `identifyexecutor()` / `getexecutorname()` (`&ex=...`)
 * 2. Executor-specific fingerprint headers (e.g. `Delta-Fingerprint`, `Wave-Fingerprint`)
 * 3. User-Agent signature extraction
 */
export function resolveExecutorName(
  reportedExecutor: unknown,
  headers: IncomingHttpHeaders
): string {
  const fromClient = sanitizeExecutorName(reportedExecutor);
  if (fromClient) return fromClient;

  for (const [headerName, label] of HEADER_TO_EXECUTOR_LABEL) {
    const val = headers[headerName];
    if (typeof val === 'string' && val.trim().length > 0) {
      return label;
    }
  }

  return extractExecutorLabel(headers['user-agent']);
}

export interface CreatedTicket {
  nonce: string;
  token: string;
  challenge: string;
  mul: number;
  add: number;
  exp: number;
}

/**
 * Generates a short-lived (45s), single-use, UA-family-bound signed ticket
 * paired with a fresh cryptographic challenge for Stage-1 -> Stage-2 handshake.
 *
 * Dual-stack IPv4/IPv6 and CGNAT egress switches between Stage-1 and Stage-2
 * no longer break legitimate Roblox users; security is enforced via single-use
 * HMAC nonce, rawId binding, UA-family binding, and Roblox runtime proof.
 */
export function createDeliveryTicket(
  rawId: string,
  slug: string,
  clientIp: string,
  now = Date.now(),
  userAgent?: string | string[]
): CreatedTicket {
  const challenge = crypto.randomBytes(10).toString('hex');
  const mul = 31 + (crypto.randomBytes(1)[0] % 60);
  const add = 7 + (crypto.randomBytes(1)[0] % 113);
  const nonce = crypto.randomBytes(16).toString('hex');
  const exp = now + TICKET_TTL_MS;

  const payload: TicketPayload = {
    nonce,
    rawId: rawId.trim().toLowerCase(),
    slug: slug.trim().toLowerCase(),
    ipHash: hashClientIp(clientIp),
    uaHash: hashClientUaFamily(userAgent),
    challenge,
    mul,
    add,
    exp,
  };
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = signShield(`ticket.${encoded}`);
  return {
    nonce,
    token: `${encoded}.${sig}`,
    challenge,
    mul,
    add,
    exp,
  };
}

export function invalidateDeliveryTicket(ticket: string, now = Date.now()): string | null {
  if (!ticket || typeof ticket !== 'string') return null;
  const parts = ticket.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!safeEqual(sig, signShield(`ticket.${encoded}`))) return null;
  try {
    const parsed = JSON.parse(base64UrlDecode(encoded)) as TicketPayload;
    if (parsed?.nonce && parsed?.exp) {
      consumedTicketNonces.set(parsed.nonce, Math.max(parsed.exp, now + 60_000));
      stage1DumpTracker.resolve(parsed.nonce);
      return parsed.nonce;
    }
  } catch {
    // Ignore malformed tokens
  }
  return null;
}

export function verifyAndConsumeDeliveryTicket(
  ticket: string,
  expectedRawId: string,
  clientIp: string,
  now = Date.now(),
  userAgent?: string | string[]
): { valid: boolean; payload?: TicketPayload; ipChanged?: boolean; reason?: string } {
  if (!ticket || typeof ticket !== 'string' || ticket.length > 1200) {
    return { valid: false, reason: 'Missing or malformed delivery ticket' };
  }
  const parts = ticket.split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'Invalid delivery ticket format' };
  }
  const [encoded, sig] = parts;
  const expectedSig = signShield(`ticket.${encoded}`);
  if (!safeEqual(sig, expectedSig)) {
    return { valid: false, reason: 'Invalid delivery ticket signature' };
  }

  try {
    const parsed = JSON.parse(base64UrlDecode(encoded)) as TicketPayload;
    pruneConsumedTickets(now);

    if (!parsed || typeof parsed.nonce !== 'string' || typeof parsed.exp !== 'number') {
      return { valid: false, reason: 'Corrupted ticket payload' };
    }
    if (parsed.exp < now) {
      return { valid: false, reason: 'Delivery ticket expired' };
    }
    if (consumedTicketNonces.has(parsed.nonce)) {
      return { valid: false, reason: 'Delivery ticket already consumed (replay blocked)' };
    }
    if (parsed.rawId !== expectedRawId.trim().toLowerCase()) {
      return { valid: false, reason: 'Ticket script mismatch' };
    }

    // Enforce executor UA-family binding when provided (prevents cross-client ticket theft
    // while allowing dual-stack IPv4/IPv6 and CGNAT NAT switching without false positives).
    if (parsed.uaHash && userAgent !== undefined) {
      const incomingUaHash = hashClientUaFamily(userAgent);
      if (!safeEqual(parsed.uaHash, incomingUaHash)) {
        return { valid: false, reason: 'Ticket client signature mismatch' };
      }
    }

    const ipChanged = !safeEqual(parsed.ipHash, hashClientIp(clientIp));

    // Consume immediately (strictly single-use!) and clear pending Stage-1 dump timer
    consumedTicketNonces.set(parsed.nonce, parsed.exp);
    stage1DumpTracker.resolve(parsed.nonce);
    return { valid: true, payload: parsed, ipChanged };
  } catch {
    return { valid: false, reason: 'Unable to parse delivery ticket' };
  }
}

/**
 * Generates an HMAC-signed live session heartbeat token bound to
 * (sessionId, scriptId, rawId, keyId, hwidHash, robloxUserId) so both keyed and keyless
 * scripts enforce real-time admin kicks, player bans, key revocations, and live presence.
 */
export function createSessionHeartbeatToken(
  sessionId: string,
  scriptId: string,
  rawId: string,
  keyId: string | null,
  hwidHash: string,
  robloxUserId = '0',
  now = Date.now()
): string {
  const payload: HeartbeatSessionPayload = {
    sessionId: sessionId.trim(),
    scriptId: scriptId.trim(),
    rawId: rawId.trim().toLowerCase(),
    keyId: keyId ? keyId.trim() : null,
    hwidHash: hwidHash.trim(),
    robloxUserId: String(robloxUserId || '0').trim(),
    exp: now + HEARTBEAT_TTL_MS,
  };
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = signShield(`hb.${encoded}`);
  return `${encoded}.${sig}`;
}

export function verifySessionHeartbeatToken(
  token: string,
  expectedRawId: string,
  now = Date.now()
): { valid: boolean; payload?: HeartbeatSessionPayload; reason?: string } {
  if (!token || typeof token !== 'string' || token.length > 1024) {
    return { valid: false, reason: 'Missing or invalid heartbeat token' };
  }
  const parts = token.split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'Malformed heartbeat token' };
  }
  const [encoded, sig] = parts;
  if (!safeEqual(sig, signShield(`hb.${encoded}`))) {
    return { valid: false, reason: 'Invalid heartbeat signature' };
  }
  try {
    const parsed = JSON.parse(base64UrlDecode(encoded)) as HeartbeatSessionPayload;
    if (
      !parsed ||
      typeof parsed.sessionId !== 'string' ||
      typeof parsed.scriptId !== 'string' ||
      typeof parsed.rawId !== 'string' ||
      (parsed.keyId !== null && typeof parsed.keyId !== 'string') ||
      typeof parsed.hwidHash !== 'string' ||
      typeof parsed.robloxUserId !== 'string' ||
      typeof parsed.exp !== 'number'
    ) {
      return { valid: false, reason: 'Corrupted heartbeat payload' };
    }
    if (parsed.exp < now) {
      return { valid: false, reason: 'Session heartbeat expired' };
    }
    if (parsed.rawId !== expectedRawId.trim().toLowerCase()) {
      return { valid: false, reason: 'Heartbeat script mismatch' };
    }
    return { valid: true, payload: parsed };
  } catch {
    return { valid: false, reason: 'Unable to parse heartbeat token' };
  }
}

function randIdent(prefix = '_h'): string {
  return `${prefix}${crypto.randomBytes(3).toString('hex')}`;
}

export function escapeLuaString(input: string): string {
  return String(input)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '')
    .replace(/\n/g, ' ');
}

/**
 * Polymorphically wraps a small Lua script (such as Stage-1) inside a randomized
 * Base64 + 32-byte key + LCG XOR self-unpacker so that running `print(game:HttpGet(...))`
 * reveals ZERO readable URLs, endpoints, tickets, or logic.
 */
export function wrapLuaPolymorphic(innerSource: string): string {
  const plainBytes = Buffer.from(innerSource, 'utf8');
  const keyBytes = crypto.randomBytes(32);
  const salt = crypto.randomBytes(1)[0] || 137;
  const step = 17 + (crypto.randomBytes(1)[0] % 41);

  const encrypted = Buffer.allocUnsafe(plainBytes.length);
  for (let i = 0; i < plainBytes.length; i++) {
    const k = keyBytes[i % keyBytes.length];
    const mask = (k + (((i & 255) * step + salt) & 255)) & 255;
    encrypted[i] = plainBytes[i] ^ mask;
  }

  const blockBytes = 1024;
  const b64Chunks: string[] = [];
  for (let offset = 0; offset < encrypted.length; offset += blockBytes) {
    const end = Math.min(offset + blockBytes, encrypted.length);
    b64Chunks.push(encrypted.subarray(offset, end).toString('base64'));
  }

  const order = b64Chunks.map((_, idx) => idx);
  for (let i = order.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    const tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }

  const shuffledChunks = order.map((origIdx) => `"${b64Chunks[origIdx]}"`);
  const reassembleOrder: number[] = new Array(b64Chunks.length);
  for (let pos = 0; pos < order.length; pos++) {
    reassembleOrder[order[pos]] = pos + 1;
  }

  const vLs = randIdent('_a');
  const vPc = randIdent('_b');
  const vBxor = randIdent('_c');
  const vLut = randIdent('_d');
  const vKey = randIdent('_k');
  const vChunks = randIdent('_x');
  const vOrder = randIdent('_m');
  const vOut = randIdent('_o');
  const vBuf = randIdent('_u');
  const vIdx = randIdent('_n');
  const vFn = randIdent('_f');
  const kickMsg = escapeLuaString(`[Haven hub] ${EXTRACTION_KICK_MESSAGE_AR}`);

  return (
    `return (function()\n` +
    `local ${vLs},${vPc}=loadstring,pcall\n` +
    `if type(game)~="userdata" or type(${vLs})~="function" or ${vLs}==print or ${vLs}==warn or ${vLs}==error or (type(setclipboard)=="function" and ${vLs}==setclipboard) or (type(toclipboard)=="function" and ${vLs}==toclipboard) or (type(writefile)=="function" and ${vLs}==writefile) or (type(iscclosure)=="function" and not iscclosure(${vLs})) then\n` +
    `${vPc}(function() local p=game:GetService("Players").LocalPlayer if p then p:Kick("${kickMsg}") end end)\n` +
    `return end\n` +
    `do local ok,cf=${vPc}(${vLs},"return 7391*13+47") if not ok or type(cf)~="function" then ${vPc}(function() local p=game:GetService("Players").LocalPlayer if p then p:Kick("${kickMsg}") end end) return end local rk,rv=${vPc}(cf) if not rk or rv~=96130 then ${vPc}(function() local p=game:GetService("Players").LocalPlayer if p then p:Kick("${kickMsg}") end end) return end end\n` +
    `local ${vBxor}=(bit32 and bit32.bxor) or function(a,b) local r,p=0,1 while a>0 or b>0 do local x,y=a%2,b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end\n` +
    `local _sb,_sc,_tc,_fl,_up=string.byte,string.char,table.concat,math.floor,(table.unpack or unpack)\n` +
    `local ${vLut}={} do local _z="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" for _i=1,64 do ${vLut}[_sb(_z,_i)]=_i-1 end end\n` +
    `local ${vKey}={${Array.from(keyBytes).join(',')}}\n` +
    `local ${vChunks}={${shuffledChunks.join(',')}}\n` +
    `local ${vOrder}={${reassembleOrder.join(',')}}\n` +
    `local ${vOut},${vBuf},${vIdx},_oi,_kl={},{},0,0,#${vKey}\n` +
    `for _p=1,#${vOrder} do\n` +
    `local _s=${vChunks}[${vOrder}[_p]] local _sl,_bn,_i=(_s and #_s or 0),0,1\n` +
    `while _i<=_sl do\n` +
    `local _a,${vFn}=${vLut}[_sb(_s,_i)] or 0,${vLut}[_sb(_s,_i+1)] or 0\n` +
    `local _c3,_c4=_sb(_s,_i+2),_sb(_s,_i+3)\n` +
    `local _v=_a*262144+${vFn}*4096+(${vLut}[_c3] or 0)*64+(${vLut}[_c4] or 0)\n` +
    `local _m1=(${vKey}[(${vIdx}%_kl)+1]+((((${vIdx}%256)*${step})+${salt})%256))%256 ${vIdx}=${vIdx}+1 _bn=_bn+1 ${vBuf}[_bn]=${vBxor}(_fl(_v/65536)%256,_m1)\n` +
    `if _c3~=61 then local _m2=(${vKey}[(${vIdx}%_kl)+1]+((((${vIdx}%256)*${step})+${salt})%256))%256 ${vIdx}=${vIdx}+1 _bn=_bn+1 ${vBuf}[_bn]=${vBxor}(_fl(_v/256)%256,_m2) end\n` +
    `if _c4~=61 then local _m3=(${vKey}[(${vIdx}%_kl)+1]+((((${vIdx}%256)*${step})+${salt})%256))%256 ${vIdx}=${vIdx}+1 _bn=_bn+1 ${vBuf}[_bn]=${vBxor}(_v%256,_m3) end\n` +
    `if _bn>=510 then _oi=_oi+1 ${vOut}[_oi]=_sc(_up(${vBuf},1,_bn)) _bn=0 end\n` +
    `_i=_i+4 end\n` +
    `if _bn>0 then _oi=_oi+1 ${vOut}[_oi]=_sc(_up(${vBuf},1,_bn)) end\n` +
    `end\n` +
    `local _run=${vLs}(_tc(${vOut}))\n` +
    `if type(table.clear)=="function" then table.clear(${vOut}) table.clear(${vBuf}) table.clear(${vKey}) table.clear(${vChunks}) table.clear(${vOrder}) table.clear(${vLut}) end\n` +
    `if _run then return _run() end\n` +
    `end)()\n`
  );
}

/**
 * Builds the inner Stage-1 bootstrapper source (before polymorphic wrapping).
 * - Waits cleanly for game:IsLoaded(), Players.LocalPlayer, UserId > 0, and PlaceId > 0
 *   so auto-rejoin / queue_on_teleport / autoexec executions NEVER drop or report uid=0
 * - Verifies genuine Roblox Instance environment and loadstring anti-tamper (blocks print/clipboard/file hooks)
 * - Supports custom keys (>= 3 chars) and redeems ticket cleanly even if key is missing
 * - Retries transient HttpGet network errors right after teleport
 * - NEVER contains any part of the protected script source!
 */
export function buildStage1BootstrapperSource(options: {
  origin: string;
  rawId: string;
  ticket: CreatedTicket;
  protectionMode: ScriptProtectionMode;
}): string {
  let safeOrigin = 'http://localhost:3000';
  try {
    const parsed = new URL(options.origin);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      safeOrigin = parsed.origin;
    }
  } catch {
    // Fall back to safe origin if malformed
  }

  const safeRawId = options.rawId.replace(/[^a-f0-9]/gi, '').toLowerCase();
  const basePayload = escapeLuaString(
    `${safeOrigin}/v1/payload/${safeRawId}?t=${encodeURIComponent(options.ticket.token)}`
  );
  const tamperBeacon = escapeLuaString(
    `${safeOrigin}/v1/tamper/${safeRawId}?t=${encodeURIComponent(options.ticket.token)}&r=`
  );
  const kickMsg = escapeLuaString(`[Haven hub] ${EXTRACTION_KICK_MESSAGE_AR}`);

  const vTrip = randIdent('_t');
  const vCheckC = randIdent('_c');
  const vCheckLs = randIdent('_l');
  const vHttp = randIdent('_g');
  const vHwid = randIdent('_w');
  const vPid = randIdent('_p');
  const vProof = randIdent('_x');
  const vUrl = randIdent('_u');
  const vOk = randIdent('_o');
  const vRes = randIdent('_r');
  const vFn = randIdent('_f');

  const keySnippet =
    options.protectionMode === 'keyed'
      ? `local _sk=script_key or rawget(_G,"script_key") or (type(shared)=="table" and rawget(shared,"script_key")) or (type(getgenv)=="function" and getgenv().script_key)\n` +
        `if type(_sk)=="string" then _sk=_sk:match("^%s*(.-)%s*$") else _sk="" end\n` +
        `${vUrl}=${vUrl}.."&k="..${vHttp}:UrlEncode(#_sk>=3 and _sk or "")\n`
      : '';

  const failWarn =
    options.protectionMode === 'keyed'
      ? '[Haven hub] HTTP 403 Access Denied — invalid or disabled key.'
      : '[Haven hub] HTTP 403 Access Denied.';

  return (
    `local _origLs=loadstring\n` +
    `local _origPcall=pcall\n` +
    `local _origChar=string.char\n` +
    `local _origConcat=table.concat\n` +
    `local _wait=(type(task)=="table" and task.wait) or wait\n` +
    `local _uid,_un,_dn,_pid,_jid,_ex="0","Unknown","Unknown","0","",""\n` +
    `local _lp=nil\n` +
    `local _hsSafe=nil\n` +
    `_origPcall(function()\n` +
    `  local ef=(type(identifyexecutor)=="function" and identifyexecutor) or (type(getexecutorname)=="function" and getexecutorname) or (type(get_executor_name)=="function" and get_executor_name)\n` +
    `  if ef then\n` +
    `    local en,ev=ef()\n` +
    `    if type(en)=="string" and #en>0 then\n` +
    `      _ex=(type(ev)=="string" and #ev>0 and not en:find(ev,1,true)) and (en.." "..ev) or en\n` +
    `    end\n` +
    `  end\n` +
    `  if #_ex==0 then\n` +
    `    local eg=(type(getgenv)=="function" and getgenv()) or _G\n` +
    `    if type(eg)=="table" then\n` +
    `      if eg.IS_DELTA_LOADED or eg.delta then _ex="Delta"\n` +
    `      elseif eg.fluxus then _ex="Fluxus"\n` +
    `      elseif eg.KRNL_LOADED then _ex="KRNL"\n` +
    `      elseif eg.syn then _ex="Synapse"\n` +
    `      elseif eg.SOLARA or eg.Solara then _ex="Solara"\n` +
    `      elseif eg.Wave then _ex="Wave"\n` +
    `      elseif eg.Xeno then _ex="Xeno"\n` +
    `      elseif eg.Arceus then _ex="Arceus X" end\n` +
    `    end\n` +
    `  end\n` +
    `end)\n` +
    `local function ${vTrip}(reason,shouldKick)\n` +
    `  _origPcall(function()\n` +
    `    if game and type(game.HttpGet)=="function" then\n` +
    `      local enc=function(s) return (_hsSafe and _hsSafe:UrlEncode(tostring(s))) or tostring(s):gsub("[^%w%-_%.]","") end\n` +
    `      game:HttpGet("${tamperBeacon}"..enc(reason).."&uid="..enc(_uid).."&un="..enc(_un).."&dn="..enc(_dn).."&pid="..enc(_pid).."&jid="..enc(_jid).."&ex="..enc(_ex), true)\n` +
    `    end\n` +
    `  end)\n` +
    `  if shouldKick and _lp then _origPcall(function() _lp:Kick("${kickMsg}") end) end\n` +
    `  return warn("[Haven hub] HTTP 403 Access Denied.")\n` +
    `end\n` +
    `if type(game)~="userdata" or (type(typeof)=="function" and typeof(game)~="Instance") then return ${vTrip}("MOCK_ENV",false) end\n` +
    `if type(game.GetService)~="function" or type(game.HttpGet)~="function" then return ${vTrip}("INVALID_RUNTIME",false) end\n` +
    `_origPcall(function()\n` +
    `  if type(game.IsLoaded)=="function" and not game:IsLoaded() then\n` +
    `    local _t0=os.clock()\n` +
    `    while not game:IsLoaded() and (os.clock()-_t0)<10 do if type(_wait)=="function" then _wait(0.15) else break end end\n` +
    `  end\n` +
    `end)\n` +
    `local okSvc,${vHttp}=_origPcall(function() return game:GetService("HttpService") end)\n` +
    `local okRbx,_rbx=_origPcall(function() return game:GetService("RbxAnalyticsService") end)\n` +
    `local okPlr,_plr=_origPcall(function() return game:GetService("Players") end)\n` +
    `if okSvc and ${vHttp} then _hsSafe=${vHttp} end\n` +
    `if okPlr and _plr then\n` +
    `  _lp=_plr.LocalPlayer\n` +
    `  if (not _lp or (_lp.UserId or 0)==0) and type(_wait)=="function" then\n` +
    `    local _t1=os.clock()\n` +
    `    while (not _lp or (_lp.UserId or 0)==0) and (os.clock()-_t1)<12 do\n` +
    `      _wait(0.15)\n` +
    `      _lp=_plr.LocalPlayer\n` +
    `    end\n` +
    `  end\n` +
    `  if _lp then _uid=tostring(_lp.UserId or 0) _un=tostring(_lp.Name or "Unknown") _dn=tostring(_lp.DisplayName or _un) end\n` +
    `end\n` +
    `if (game.PlaceId or 0)==0 and type(_wait)=="function" then\n` +
    `  local _t2=os.clock()\n` +
    `  while (game.PlaceId or 0)==0 and (os.clock()-_t2)<4 do _wait(0.15) end\n` +
    `end\n` +
    `_pid=tostring(game.PlaceId or 0)\n` +
    `_jid=tostring(game.JobId or "")\n` +
    `local function ${vCheckC}(fn)\n` +
    `  if type(fn)~="function" then return false end\n` +
    `  if type(iscclosure)=="function" and not iscclosure(fn) then return false end\n` +
    `  if type(debug)=="table" and type(debug.info)=="function" then\n` +
    `    local ok,ln=_origPcall(debug.info,fn,"l")\n` +
    `    if ok and type(ln)=="number" and ln>0 then return false end\n` +
    `  end\n` +
    `  return true\n` +
    `end\n` +
    `local function ${vCheckLs}(fn)\n` +
    `  if not ${vCheckC}(fn) then return false end\n` +
    `  if fn==print or fn==warn or fn==error or fn==tostring then return false end\n` +
    `  if (type(setclipboard)=="function" and fn==setclipboard) or (type(toclipboard)=="function" and fn==toclipboard) then return false end\n` +
    `  if (type(writefile)=="function" and fn==writefile) or (type(appendfile)=="function" and fn==appendfile) then return false end\n` +
    `  if (type(rconsoleprint)=="function" and fn==rconsoleprint) or (type(printconsole)=="function" and fn==printconsole) then return false end\n` +
    `  if type(getgenv)=="function" then\n` +
    `    local g=getgenv()\n` +
    `    if type(g)=="table" and g.loadstring~=nil and g.loadstring~=fn then return false end\n` +
    `  end\n` +
    `  local ck,cf=_origPcall(fn,"return 7391*13+47")\n` +
    `  if not ck or type(cf)~="function" then return false end\n` +
    `  local rk,rv=_origPcall(cf)\n` +
    `  if not rk or rv~=96130 then return false end\n` +
    `  return true\n` +
    `end\n` +
    `if not ${vCheckLs}(_origLs) then return ${vTrip}("LOADSTRING_TAMPER",true) end\n` +
    `if not (${vCheckC}(_origPcall) and ${vCheckC}(_origChar) and ${vCheckC}(_origConcat)) then return ${vTrip}("HOOK_DETECTED",true) end\n` +
    `if not (okSvc and okRbx and okPlr and ${vHttp} and _rbx and _plr) then return ${vTrip}("SERVICE_MISSING",false) end\n` +
    `local okHw,${vHwid}=_origPcall(function() return tostring(_rbx:GetClientId()) end)\n` +
    `if (not okHw or type(${vHwid})~="string" or #${vHwid}<8) and type(_wait)=="function" then\n` +
    `  _wait(0.4)\n` +
    `  okHw,${vHwid}=_origPcall(function() return tostring(_rbx:GetClientId()) end)\n` +
    `end\n` +
    `if not okHw or type(${vHwid})~="string" or #${vHwid}<8 then return ${vTrip}("HWID_MISSING",false) end\n` +
    `local ${vPid}=_pid\n` +
    `local _in="${options.ticket.challenge}|"..${vHwid}.."|"..${vPid}\n` +
    `local _acc=2166136261%2147483647\n` +
    `for _i=1,#_in do _acc=(_acc*${options.ticket.mul}+string.byte(_in,_i)+${options.ticket.add})%2147483647 end\n` +
    `local ${vProof}=tostring(_acc)\n` +
    `local ${vUrl}="${basePayload}&h="..${vHttp}:UrlEncode(${vHwid}).."&pid="..${vHttp}:UrlEncode(${vPid}).."&p="..${vProof}.."&uid="..${vHttp}:UrlEncode(_uid).."&un="..${vHttp}:UrlEncode(_un).."&dn="..${vHttp}:UrlEncode(_dn).."&jid="..${vHttp}:UrlEncode(_jid).."&ex="..${vHttp}:UrlEncode(_ex).."&_ts="..tostring(os.time())..tostring(math.random(100000,999999))\n` +
    keySnippet +
    `local ${vOk},${vRes}=false,nil\n` +
    `for _try=1,3 do\n` +
    `  ${vOk},${vRes}=_origPcall(function() return game:HttpGet(${vUrl}, true) end)\n` +
    `  if ${vOk} and type(${vRes})=="string" and #${vRes}>0 then break end\n` +
    `  if _try<3 and type(_wait)=="function" then _wait(0.6) end\n` +
    `end\n` +
    `if not ${vOk} or type(${vRes})~="string" or #${vRes}==0 then return warn("${failWarn}") end\n` +
    `if not ${vCheckLs}(loadstring) or loadstring~=_origLs then return ${vTrip}("LOADSTRING_SWAP",true) end\n` +
    `local ${vFn}=_origLs(${vRes})\n` +
    `if not ${vFn} then return warn("[Haven hub] Access Denied.") end\n` +
    `return ${vFn}()\n`
  );
}

/**
 * Stage-1 Haven Team Protected Bootstrapper (polymorphically obfuscated):
 * Printing the HTTP response via `print(game:HttpGet(...))` reveals ZERO readable URLs,
 * endpoints, tickets, or logic, and NEVER contains any part of the protected script source.
 */
export function buildStage1Bootstrapper(options: {
  origin: string;
  rawId: string;
  ticket: CreatedTicket;
  protectionMode: ScriptProtectionMode;
}): string {
  return wrapLuaPolymorphic(buildStage1BootstrapperSource(options));
}

export interface PayloadHeartbeatOptions {
  origin: string;
  rawId: string;
  sessionToken: string;
}

/**
 * Polymorphic Multi-Layer Shuffled Stream Encryption for Stage-2:
 * - Splits source into randomized chunks and shuffles block order with permutation map
 * - Encrypts each byte with a fresh 32-byte key + dynamic LCG stream mask
 * - Uses fresh randomized Lua variable identifiers on every single request
 * - Verifies `loadstring` integrity (blocks `loadstring = print`, clipboard/file redirects, Lua hooks)
 *   and immediately wipes decrypted chunk buffers from memory after compilation
 * - Runs an HTTP Long-Polling instant kill-switch (`?lp=1`) so admin Kick / Ban / Key Revocation /
 *   Script Disable executes in < 1 second instead of waiting 15–30s
 * - Runs a continuous live anti-extraction watchdog that detects runtime hooking or active dumper/spy
 *   GUIs, immediately reports the account as Suspicious to the Admin Console, and kicks the player
 *   with `[Haven hub] تم طردك بسبب محاولة استخراج السكربت`
 */
export function encodeLuaPayload(
  sourceCode: string,
  heartbeat?: PayloadHeartbeatOptions
): string {
  const plainBytes = Buffer.from(sourceCode, 'utf8');
  const keyBytes = crypto.randomBytes(32);
  const salt = crypto.randomBytes(1)[0] || 137;
  const step = 17 + (crypto.randomBytes(1)[0] % 41);

  const encrypted = Buffer.allocUnsafe(plainBytes.length);
  for (let i = 0; i < plainBytes.length; i++) {
    const k = keyBytes[i % keyBytes.length];
    const mask = (k + (((i & 255) * step + salt) & 255)) & 255;
    encrypted[i] = plainBytes[i] ^ mask;
  }

  const useCompactBase64 = encrypted.length > 64 * 1024;

  const vBxor = randIdent('_b');
  const vKey = randIdent('_k');
  const vChunks = randIdent('_c');
  const vOrder = randIdent('_m');
  const vOut = randIdent('_o');
  const vIdx = randIdent('_n');
  const vFn = randIdent('_f');

  const keyStr = Array.from(keyBytes).join(',');
  const extractionKickMsg = escapeLuaString(`[Haven hub] ${EXTRACTION_KICK_MESSAGE_AR}`);

  let liveControlSnippet = '';
  if (heartbeat?.sessionToken && heartbeat.rawId && heartbeat.origin) {
    let safeHbOrigin = 'http://localhost:3000';
    try {
      const parsed = new URL(heartbeat.origin);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        safeHbOrigin = parsed.origin;
      }
    } catch {
      // Fall back to safe origin
    }
    const safeHbRawId = heartbeat.rawId.replace(/[^a-f0-9]/gi, '').toLowerCase();
    const encodedSession = encodeURIComponent(heartbeat.sessionToken);
    const hbBase = escapeLuaString(
      `${safeHbOrigin}/v1/heartbeat/${safeHbRawId}?s=${encodedSession}&lp=1&_ts=`
    );
    const hbRejoinBase = escapeLuaString(
      `${safeHbOrigin}/v1/heartbeat/${safeHbRawId}?s=${encodedSession}&rejoin=1&_ts=`
    );
    const tamperLiveBase = escapeLuaString(
      `${safeHbOrigin}/v1/tamper/${safeHbRawId}?s=${encodedSession}&r=`
    );
    const vSpawn = randIdent('_s');
    const vWait = randIdent('_w');
    const vWatch = randIdent('_v');
    const vAlive = randIdent('_a');
    const vRunTag = randIdent('_rt');
    const vRejoin = randIdent('_rj');

    // Sleek in-game notification presenter (StarterGui SetCore + floating Haven hub toast GUI)
    // Displays admin messages cleanly on-screen without kicking or interrupting the script.
    const notifyHelperLua =
      `local function _hvNotify(raw)\n` +
      `  local sep=raw:find("|",1,true)\n` +
      `  local ttl=(sep and sep>1) and raw:sub(1,sep-1) or "Haven hub"\n` +
      `  local msg=(sep and #raw>sep) and raw:sub(sep+1) or raw\n` +
      `  pcall(function() warn("[Haven hub] "..ttl..": "..msg) end)\n` +
      `  pcall(function()\n` +
      `    local sg=game:GetService("StarterGui")\n` +
      `    if sg then sg:SetCore("SendNotification",{Title=ttl,Text=msg,Duration=8}) end\n` +
      `  end)\n` +
      `  pcall(function()\n` +
      `    local parent=(type(gethui)=="function" and gethui()) or nil\n` +
      `    if not parent then local okC,cg=pcall(function() return game:GetService("CoreGui") end) if okC then parent=cg end end\n` +
      `    if not parent then local lp=game:GetService("Players").LocalPlayer if lp then parent=lp:FindFirstChildOfClass("PlayerGui") end end\n` +
      `    if not parent then return end\n` +
      `    local old=parent:FindFirstChild("_HavenNoticeGui") if old then old:Destroy() end\n` +
      `    local gui=Instance.new("ScreenGui") gui.Name="_HavenNoticeGui" gui.ResetOnSpawn=false gui.DisplayOrder=999999 gui.Parent=parent\n` +
      `    local fr=Instance.new("Frame") fr.AnchorPoint=Vector2.new(0.5,0) fr.Position=UDim2.new(0.5,0,0,18) fr.Size=UDim2.new(0,380,0,76) fr.BackgroundColor3=Color3.fromRGB(10,14,20) fr.BackgroundTransparency=0.06 fr.BorderSizePixel=0 fr.Parent=gui\n` +
      `    local cr=Instance.new("UICorner") cr.CornerRadius=UDim.new(0,12) cr.Parent=fr\n` +
      `    local st=Instance.new("UIStroke") st.Color=Color3.fromRGB(16,185,129) st.Thickness=1.5 st.Parent=fr\n` +
      `    local tLbl=Instance.new("TextLabel") tLbl.BackgroundTransparency=1 tLbl.Position=UDim2.new(0,14,0,8) tLbl.Size=UDim2.new(1,-28,0,22) tLbl.Font=Enum.Font.GothamBold tLbl.TextSize=14 tLbl.TextColor3=Color3.fromRGB(52,211,153) tLbl.TextXAlignment=Enum.TextXAlignment.Left tLbl.TextTruncate=Enum.TextTruncate.AtEnd tLbl.Text=ttl tLbl.Parent=fr\n` +
      `    local mLbl=Instance.new("TextLabel") mLbl.BackgroundTransparency=1 mLbl.Position=UDim2.new(0,14,0,30) mLbl.Size=UDim2.new(1,-28,0,38) mLbl.Font=Enum.Font.Gotham mLbl.TextSize=13 mLbl.TextColor3=Color3.fromRGB(241,245,249) mLbl.TextWrapped=true mLbl.TextXAlignment=Enum.TextXAlignment.Left mLbl.TextYAlignment=Enum.TextYAlignment.Top mLbl.Text=msg mLbl.Parent=fr\n` +
      `    local sp=(type(task)=="table" and task.delay) or nil\n` +
      `    if sp then sp(8,function() pcall(function() if gui and gui.Parent then gui:Destroy() end end) end) end\n` +
      `  end)\n` +
      `end\n`;

    // Compact self-contained rejoin re-attach beacon prepended whenever the script calls
    // queue_on_teleport / queueonteleport / syn.queue_on_teleport / fluxus.queue_on_teleport.
    // Immediately re-registers the player in the Haven hub dashboard after rejoin & preserves
    // instant long-polling Kick/Ban/Notify across consecutive rejoins!
    const rejoinBeaconLua =
      `local _selfSrc=...\n` +
      `do\n` +
      `  local _pc,_ls=pcall,loadstring\n` +
      `  local _sp=(type(task)=="table" and task.spawn) or spawn\n` +
      `  local _wt=(type(task)=="table" and task.wait) or wait\n` +
      `  local _gv=(type(getgenv)=="function" and getgenv()) or _G\n` +
      `  if type(game)=="userdata" and not _gv["__hv_rj_${safeHbRawId}"] then\n` +
      `    local _tag="${vRunTag}_"..tostring(os.clock())\n` +
      `    _gv["__hv_rj_${safeHbRawId}"]=_tag\n` +
      `    _gv["__hv_hb_${safeHbRawId}"]=_tag\n` +
      notifyHelperLua +
      `    if type(_selfSrc)=="string" and #_selfSrc>0 then\n` +
      `      _pc(function()\n` +
      `        local _hdr=string.format("local _s=%q local _f=loadstring(_s) if _f and _f(_s)==false then return end\\n",_selfSrc)\n` +
      `        local function _wq(o)\n` +
      `          if type(o)~="function" then return o end\n` +
      `          return function(c,...) if type(c)=="string" and #c>0 and not c:find("__hv_rj_${safeHbRawId}",1,true) then c=_hdr..c end return o(c,...) end\n` +
      `        end\n` +
      `        if type(queue_on_teleport)=="function" then local w=_wq(queue_on_teleport) _gv.queue_on_teleport=w _G.queue_on_teleport=w end\n` +
      `        if type(queueonteleport)=="function" then local w=_wq(queueonteleport) _gv.queueonteleport=w _G.queueonteleport=w end\n` +
      `        if type(syn)=="table" and type(syn.queue_on_teleport)=="function" then syn.queue_on_teleport=_wq(syn.queue_on_teleport) end\n` +
      `        if type(fluxus)=="table" and type(fluxus.queue_on_teleport)=="function" then fluxus.queue_on_teleport=_wq(fluxus.queue_on_teleport) end\n` +
      `      end)\n` +
      `    end\n` +
      `    _pc(function()\n` +
      `      if type(game.IsLoaded)=="function" and not game:IsLoaded() then\n` +
      `        local t0=os.clock() while not game:IsLoaded() and (os.clock()-t0)<10 do if type(_wt)=="function" then _wt(0.15) else break end end\n` +
      `      end\n` +
      `    end)\n` +
      `    local okHs,_hs=_pc(function() return game:GetService("HttpService") end)\n` +
      `    local okPl,_pl=_pc(function() return game:GetService("Players") end)\n` +
      `    local _lp=(okPl and _pl and _pl.LocalPlayer) or nil\n` +
      `    if (not _lp or (_lp.UserId or 0)==0) and type(_wt)=="function" then\n` +
      `      local t1=os.clock() while (not _lp or (_lp.UserId or 0)==0) and (os.clock()-t1)<12 do _wt(0.15) _lp=okPl and _pl and _pl.LocalPlayer or nil end\n` +
      `    end\n` +
      `    local enc=function(s) return (okHs and _hs and _hs:UrlEncode(tostring(s))) or tostring(s):gsub("[^%w%-_%.]","") end\n` +
      `    local uid=tostring((_lp and _lp.UserId) or 0)\n` +
      `    local un=tostring((_lp and _lp.Name) or "Unknown")\n` +
      `    local dn=tostring((_lp and _lp.DisplayName) or un)\n` +
      `    local pid=tostring(game.PlaceId or 0)\n` +
      `    local jid=tostring(game.JobId or "")\n` +
      `    local ex=""\n` +
      `    _pc(function() local ef=(type(identifyexecutor)=="function" and identifyexecutor) or (type(getexecutorname)=="function" and getexecutorname) if ef then local en,ev=ef() if type(en)=="string" and #en>0 then ex=(type(ev)=="string" and #ev>0 and not en:find(ev,1,true)) and (en.." "..ev) or en end end end)\n` +
      `    local okR,resR=false,nil\n` +
      `    for _k=1,3 do\n` +
      `      okR,resR=_pc(function() return game:HttpGet("${hbRejoinBase}"..tostring(os.time())..tostring(math.random(100000,999999)).."&pid="..enc(pid).."&jid="..enc(jid).."&uid="..enc(uid).."&un="..enc(un).."&dn="..enc(dn).."&ex="..enc(ex), true) end)\n` +
      `      if okR and type(resR)=="string" and #resR>0 then break end\n` +
      `      if _k<3 and type(_wt)=="function" then _wt(0.5) end\n` +
      `    end\n` +
      `    if okR and type(resR)=="string" and (resR:sub(1,7)=="REVOKED" or resR:sub(1,4)=="KICK") then\n` +
      `      local sep=resR:find(":",1,true)\n` +
      `      local msg=(sep and #resR>sep) and resR:sub(sep+1) or "Access denied by Haven Team."\n` +
      `      _pc(function() _G.__HAVEN_REVOKED=true _gv.__HAVEN_REVOKED=true end)\n` +
      `      _pc(function() if _lp then _lp:Kick("[Haven hub] "..msg) end end)\n` +
      `      return false\n` +
      `    elseif okR and type(resR)=="string" and resR:sub(1,7)=="NOTIFY:" then\n` +
      `      _hvNotify(resR:sub(8))\n` +
      `    end\n` +
      `    if type(_sp)=="function" and type(_wt)=="function" then\n` +
      `      _sp(function()\n` +
      `        while _gv["__hv_hb_${safeHbRawId}"]==_tag do\n` +
      `          local qE="&pid="..enc(game.PlaceId or 0).."&jid="..enc(game.JobId or "")\n` +
      `          local okH,hbR=_pc(function() return game:HttpGet("${hbBase}"..tostring(os.time())..tostring(math.random(100000,999999))..qE, true) end)\n` +
      `          if okH and type(hbR)=="string" then\n` +
      `            if hbR:sub(1,7)=="NOTIFY:" then\n` +
      `              _hvNotify(hbR:sub(8))\n` +
      `            elseif hbR:sub(1,7)=="REVOKED" or hbR:sub(1,4)=="KICK" then\n` +
      `              local sep=hbR:find(":",1,true)\n` +
      `              local msg=(sep and #hbR>sep) and hbR:sub(sep+1) or "Access denied by Haven Team."\n` +
      `              _pc(function() _G.__HAVEN_REVOKED=true _gv.__HAVEN_REVOKED=true end)\n` +
      `              _pc(function() local p=game:GetService("Players").LocalPlayer if p then p:Kick("[Haven hub] "..msg) end end)\n` +
      `              break\n` +
      `            end\n` +
      `          end\n` +
      `          if not _wt(0.35) then break end\n` +
      `        end\n` +
      `      end)\n` +
      `    end\n` +
      `  end\n` +
      `end\n` +
      `return true`;
    const escapedRejoinBeacon = escapeLuaString(rejoinBeaconLua.replace(/\n/g, ' '));

    liveControlSnippet =
      `local ${vSpawn}=(type(task)=="table" and task.spawn) or spawn\n` +
      `local ${vWait}=(type(task)=="table" and task.wait) or wait\n` +
      `local ${vAlive}=true\n` +
      `local _hvEnv=(type(getgenv)=="function" and getgenv()) or _G\n` +
      `local _hvTag="${vRunTag}_"..tostring(os.clock())\n` +
      `_origPcall(function() _hvEnv["__hv_hb_${safeHbRawId}"]=_hvTag _hvEnv["__hv_rj_${safeHbRawId}"]=_hvTag end)\n` +
      notifyHelperLua +
      `local ${vRejoin}="${escapedRejoinBeacon}"\n` +
      `_origPcall(function()\n` +
      `  local _rjHdr=string.format("local _s=%q local _f=loadstring(_s) if _f and _f(_s)==false then return end\\n",${vRejoin})\n` +
      `  local function _wrapQot(origFn)\n` +
      `    if type(origFn)~="function" then return origFn end\n` +
      `    return function(code,...)\n` +
      `      if type(code)=="string" and #code>0 and not code:find("__hv_rj_${safeHbRawId}",1,true) then\n` +
      `        code=_rjHdr..code\n` +
      `      end\n` +
      `      return origFn(code,...)\n` +
      `    end\n` +
      `  end\n` +
      `  if type(queue_on_teleport)=="function" then local w=_wrapQot(queue_on_teleport) _hvEnv.queue_on_teleport=w _G.queue_on_teleport=w end\n` +
      `  if type(queueonteleport)=="function" then local w=_wrapQot(queueonteleport) _hvEnv.queueonteleport=w _G.queueonteleport=w end\n` +
      `  if type(syn)=="table" and type(syn.queue_on_teleport)=="function" then syn.queue_on_teleport=_wrapQot(syn.queue_on_teleport) end\n` +
      `  if type(fluxus)=="table" and type(fluxus.queue_on_teleport)=="function" then fluxus.queue_on_teleport=_wrapQot(fluxus.queue_on_teleport) end\n` +
      `end)\n` +
      `local function ${vWatch}(reason)\n` +
      `  if not ${vAlive} then return end\n` +
      `  ${vAlive}=false\n` +
      `  _origPcall(function() _G.__HAVEN_REVOKED=true if type(getgenv)=="function" then getgenv().__HAVEN_REVOKED=true end end)\n` +
      `  _origPcall(function()\n` +
      `    local okHs,_hs=_origPcall(function() return game:GetService("HttpService") end)\n` +
      `    local okPl,_pl=_origPcall(function() return game:GetService("Players") end)\n` +
      `    local lp=(okPl and _pl and _pl.LocalPlayer) or nil\n` +
      `    local enc=function(s) return (okHs and _hs and _hs:UrlEncode(tostring(s))) or tostring(s):gsub("[^%w%-_%.]","") end\n` +
      `    local uid=tostring((lp and lp.UserId) or 0)\n` +
      `    local un=tostring((lp and lp.Name) or "Unknown")\n` +
      `    local dn=tostring((lp and lp.DisplayName) or un)\n` +
      `    local pid=tostring(game.PlaceId or 0)\n` +
      `    local jid=tostring(game.JobId or "")\n` +
      `    local ex=""\n` +
      `    _origPcall(function() local ef=(type(identifyexecutor)=="function" and identifyexecutor) or (type(getexecutorname)=="function" and getexecutorname) if ef then local en,ev=ef() if type(en)=="string" and #en>0 then ex=(type(ev)=="string" and #ev>0 and not en:find(ev,1,true)) and (en.." "..ev) or en end end end)\n` +
      `    game:HttpGet("${tamperLiveBase}"..enc(reason).."&uid="..enc(uid).."&un="..enc(un).."&dn="..enc(dn).."&pid="..enc(pid).."&jid="..enc(jid).."&ex="..enc(ex), true)\n` +
      `  end)\n` +
      `  warn("${extractionKickMsg}")\n` +
      `  _origPcall(function() local lp=game:GetService("Players").LocalPlayer if lp then lp:Kick("${extractionKickMsg}") end end)\n` +
      `end\n` +
      `if type(${vSpawn})=="function" and type(${vWait})=="function" then\n` +
      `  ${vSpawn}(function()\n` +
      `    local okHs,_hs=_origPcall(function() return game:GetService("HttpService") end)\n` +
      `    while ${vAlive} and _hvEnv["__hv_hb_${safeHbRawId}"]==_hvTag do\n` +
      `      local pidNow=tostring(game.PlaceId or 0)\n` +
      `      local jidNow=tostring(game.JobId or "")\n` +
      `      local qExtra=(okHs and _hs) and ("&pid=".._hs:UrlEncode(pidNow).."&jid=".._hs:UrlEncode(jidNow)) or ""\n` +
      `      local okHb,hbRes=_origPcall(function() return game:HttpGet("${hbBase}"..tostring(os.time())..tostring(math.random(100000,999999))..qExtra, true) end)\n` +
      `      if okHb and type(hbRes)=="string" then\n` +
      `        if hbRes:sub(1,7)=="NOTIFY:" then\n` +
      `          _hvNotify(hbRes:sub(8))\n` +
      `        elseif hbRes:sub(1,7)=="REVOKED" or hbRes:sub(1,4)=="KICK" then\n` +
      `          ${vAlive}=false\n` +
      `          local sep=hbRes:find(":",1,true)\n` +
      `          local msg=(sep and #hbRes>sep) and hbRes:sub(sep+1) or "Access denied by Haven Team."\n` +
      `          _origPcall(function() _G.__HAVEN_REVOKED=true if type(getgenv)=="function" then getgenv().__HAVEN_REVOKED=true end end)\n` +
      `          warn("[Haven hub] "..msg)\n` +
      `          _origPcall(function() local lp=game:GetService("Players").LocalPlayer if lp then lp:Kick("[Haven hub] "..msg) end end)\n` +
      `          break\n` +
      `        end\n` +
      `      end\n` +
      `      if not ${vWait}(0.35) then break end\n` +
      `    end\n` +
      `  end)\n` +
      `  ${vSpawn}(function()\n` +
      `    local _badGui={"httpspy","scriptdumper","simplespy","hydroxide","remotespy","rspy","turtlespy","cobaltspy","luadumper"}\n` +
      `    local function _scanContainer(container)\n` +
      `      if not container then return nil end\n` +
      `      local okC,kids=_origPcall(function() return container:GetChildren() end)\n` +
      `      if not okC or type(kids)~="table" then return nil end\n` +
      `      for _i=1,#kids do\n` +
      `        local nm=tostring(kids[_i].Name or ""):lower()\n` +
      `        for _j=1,#_badGui do\n` +
      `          if nm:find(_badGui[_j],1,true) then return "DUMPER_GUI_".._badGui[_j]:upper() end\n` +
      `        end\n` +
      `      end\n` +
      `      return nil\n` +
      `    end\n` +
      `    while ${vAlive} and _hvEnv["__hv_hb_${safeHbRawId}"]==_hvTag and ${vWait}(1.5) do\n` +
      `      if loadstring~=_origLs or loadstring==print or loadstring==warn or loadstring==error or (type(setclipboard)=="function" and loadstring==setclipboard) or (type(toclipboard)=="function" and loadstring==toclipboard) or (type(writefile)=="function" and loadstring==writefile) then\n` +
      `        return ${vWatch}("LIVE_LOADSTRING_TAMPER")\n` +
      `      end\n` +
      `      if type(getgenv)=="function" then\n` +
      `        local g=getgenv()\n` +
      `        if type(g)=="table" and g.loadstring~=nil and g.loadstring~=_origLs then return ${vWatch}("LIVE_GENV_LOADSTRING_HOOK") end\n` +
      `      end\n` +
      `      if string.char~=_origChar or table.concat~=_origConcat or pcall~=_origPcall then\n` +
      `        return ${vWatch}("LIVE_CORE_HOOK")\n` +
      `      end\n` +
      `      if type(iscclosure)=="function" and not iscclosure(loadstring) then\n` +
      `        return ${vWatch}("LIVE_NON_CCLOSURE_LS")\n` +
      `      end\n` +
      `      local ck,cf=_origPcall(_origLs,"return 421*17+9")\n` +
      `      if not ck or type(cf)~="function" then return ${vWatch}("LIVE_LS_CANARY_COMPILE") end\n` +
      `      local rk,rv=_origPcall(cf)\n` +
      `      if not rk or rv~=7166 then return ${vWatch}("LIVE_LS_CANARY_RESULT") end\n` +
      `      local okCg,cg=_origPcall(function() return game:GetService("CoreGui") end)\n` +
      `      local hit=okCg and _scanContainer(cg) or nil\n` +
      `      if hit then return ${vWatch}(hit) end\n` +
      `      local okPl,pl=_origPcall(function() return game:GetService("Players") end)\n` +
      `      local pg=okPl and pl and pl.LocalPlayer and pl.LocalPlayer:FindFirstChildOfClass("PlayerGui") or nil\n` +
      `      local hitPg=_scanContainer(pg)\n` +
      `      if hitPg then return ${vWatch}(hitPg) end\n` +
      `    end\n` +
      `  end)\n` +
      `end\n`;
  }

  const headerPreamble =
    `-- Haven Team Protected Runtime\n` +
    `local _origLs=loadstring\n` +
    `local _origPcall=pcall\n` +
    `local _origChar=string.char\n` +
    `local _origConcat=table.concat\n` +
    `if type(game)~="userdata" then return end\n` +
    `if type(_origLs)~="function" or _origLs==print or _origLs==warn or _origLs==error or (type(setclipboard)=="function" and _origLs==setclipboard) or (type(writefile)=="function" and _origLs==writefile) then return end\n` +
    `if type(iscclosure)=="function" and not iscclosure(_origLs) then return end\n` +
    `do local _ck,_cf=_origPcall(_origLs,"return 7391*13+47") if not _ck or type(_cf)~="function" then return end local _rk,_rv=_origPcall(_cf) if not _rk or _rv~=96130 then return end end\n` +
    liveControlSnippet +
    `local ${vBxor}=(bit32 and bit32.bxor) or function(a,b) local r,p=0,1 while a>0 or b>0 do local x,y=a%2,b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end\n` +
    `local ${vKey}={${keyStr}}\n`;

  if (useCompactBase64) {
    // High-performance compact Base64 shuffled stream for large scripts (>64KB up to tens of MB)
    // Uses 64KB raw encrypted blocks (~87KB Base64 strings) so Luau parses & decrypts 10MB+ in milliseconds.
    const blockBytes = 64 * 1024;
    const b64Chunks: string[] = [];
    for (let offset = 0; offset < encrypted.length; offset += blockBytes) {
      const end = Math.min(offset + blockBytes, encrypted.length);
      b64Chunks.push(encrypted.subarray(offset, end).toString('base64'));
    }

    const order = b64Chunks.map((_, idx) => idx);
    for (let i = order.length - 1; i > 0; i--) {
      const j = crypto.randomInt(0, i + 1);
      const tmp = order[i];
      order[i] = order[j];
      order[j] = tmp;
    }

    const shuffledChunks = order.map((origIdx) => `"${b64Chunks[origIdx]}"`);
    const reassembleOrder: number[] = new Array(b64Chunks.length);
    for (let pos = 0; pos < order.length; pos++) {
      reassembleOrder[order[pos]] = pos + 1;
    }

    const vLut = randIdent('_d');
    const vBuf = randIdent('_u');
    const orderLua = reassembleOrder.join(',');

    return (
      headerPreamble +
      `local _origByte=string.byte\n` +
      `local _origFloor=math.floor\n` +
      `local _origUnpack=table.unpack or unpack\n` +
      `local ${vLut}={}\n` +
      `do local _a="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/" for _i=1,64 do ${vLut}[_origByte(_a,_i)]=_i-1 end end\n` +
      `local ${vChunks}={${shuffledChunks.join(',')}}\n` +
      `local ${vOrder}={${orderLua}}\n` +
      `local ${vOut}={}\n` +
      `local ${vBuf}={}\n` +
      `local ${vIdx}=0\n` +
      `local _oi=0\n` +
      `local _klen=#${vKey}\n` +
      `for _p=1,#${vOrder} do\n` +
      `  local _s=${vChunks}[${vOrder}[_p]]\n` +
      `  local _slen=#_s\n` +
      `  local _bn=0\n` +
      `  local _i=1\n` +
      `  while _i<=_slen do\n` +
      `    local _a=${vLut}[_origByte(_s,_i)] or 0\n` +
      `    local _b=${vLut}[_origByte(_s,_i+1)] or 0\n` +
      `    local _c3=_origByte(_s,_i+2)\n` +
      `    local _c4=_origByte(_s,_i+3)\n` +
      `    local _c=${vLut}[_c3] or 0\n` +
      `    local _d=${vLut}[_c4] or 0\n` +
      `    local _v=_a*262144+_b*4096+_c*64+_d\n` +
      `    local _m1=(${vKey}[(${vIdx}%_klen)+1]+((((${vIdx}%256)*${step})+${salt})%256))%256\n` +
      `    ${vIdx}=${vIdx}+1\n` +
      `    _bn=_bn+1\n` +
      `    ${vBuf}[_bn]=${vBxor}(_origFloor(_v/65536)%256,_m1)\n` +
      `    if _c3~=61 then\n` +
      `      local _m2=(${vKey}[(${vIdx}%_klen)+1]+((((${vIdx}%256)*${step})+${salt})%256))%256\n` +
      `      ${vIdx}=${vIdx}+1\n` +
      `      _bn=_bn+1\n` +
      `      ${vBuf}[_bn]=${vBxor}(_origFloor(_v/256)%256,_m2)\n` +
      `    end\n` +
      `    if _c4~=61 then\n` +
      `      local _m3=(${vKey}[(${vIdx}%_klen)+1]+((((${vIdx}%256)*${step})+${salt})%256))%256\n` +
      `      ${vIdx}=${vIdx}+1\n` +
      `      _bn=_bn+1\n` +
      `      ${vBuf}[_bn]=${vBxor}(_v%256,_m3)\n` +
      `    end\n` +
      `    if _bn>=510 then\n` +
      `      _oi=_oi+1\n` +
      `      ${vOut}[_oi]=_origChar(_origUnpack(${vBuf},1,_bn))\n` +
      `      _bn=0\n` +
      `    end\n` +
      `    _i=_i+4\n` +
      `  end\n` +
      `  if _bn>0 then\n` +
      `    _oi=_oi+1\n` +
      `    ${vOut}[_oi]=_origChar(_origUnpack(${vBuf},1,_bn))\n` +
      `  end\n` +
      `end\n` +
      `local ${vFn}=_origLs(_origConcat(${vOut}))\n` +
      `if type(table.clear)=="function" then table.clear(${vOut}) table.clear(${vBuf}) table.clear(${vKey}) table.clear(${vChunks}) table.clear(${vOrder}) table.clear(${vLut}) end\n` +
      `if ${vFn} then return ${vFn}() end\n`
    );
  }

  // Standard byte-array shuffled chunks for compact scripts (<= 64KB)
  const chunkCount = Math.min(
    Math.max(1, Math.ceil(encrypted.length / 48)),
    8
  );
  const chunkSize = Math.ceil(encrypted.length / chunkCount) || 1;
  const chunks: number[][] = [];
  for (let c = 0; c < chunkCount; c++) {
    chunks.push(Array.from(encrypted.subarray(c * chunkSize, (c + 1) * chunkSize)));
  }

  const order = chunks.map((_, idx) => idx);
  for (let i = order.length - 1; i > 0; i--) {
    const j = crypto.randomBytes(1)[0] % (i + 1);
    const tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }

  const shuffledChunks = order.map((origIdx) => chunks[origIdx]);
  const reassembleOrder: number[] = new Array(chunks.length);
  for (let pos = 0; pos < order.length; pos++) {
    reassembleOrder[order[pos]] = pos + 1;
  }

  const chunksLua = shuffledChunks.map((arr) => `{${arr.join(',')}}`).join(',');
  const orderLua = reassembleOrder.join(',');

  return (
    headerPreamble +
    `local ${vChunks}={${chunksLua}}\n` +
    `local ${vOrder}={${orderLua}}\n` +
    `local ${vOut}={}\n` +
    `local ${vIdx}=0\n` +
    `for _p=1,#${vOrder} do\n` +
    `  local _blk=${vChunks}[${vOrder}[_p]]\n` +
    `  for _j=1,#_blk do\n` +
    `    local _mask=(${vKey}[(${vIdx}%#${vKey})+1]+(((${vIdx}*${step})+${salt})%256))%256\n` +
    `    ${vIdx}=${vIdx}+1\n` +
    `    ${vOut}[${vIdx}]=_origChar(${vBxor}(_blk[_j],_mask))\n` +
    `  end\n` +
    `end\n` +
    `local ${vFn}=_origLs(_origConcat(${vOut}))\n` +
    `if type(table.clear)=="function" then table.clear(${vOut}) table.clear(${vKey}) table.clear(${vChunks}) table.clear(${vOrder}) end\n` +
    `if ${vFn} then return ${vFn}() end\n`
  );
}

export function generateAccessKey(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const segment = () => {
    const bytes = crypto.randomBytes(4);
    let out = '';
    for (let i = 0; i < 4; i++) {
      out += alphabet[bytes[i] % alphabet.length];
    }
    return out;
  };
  return `HV-${segment()}-${segment()}-${segment()}`;
}

export function renderBlockedBrowserHtml(): string {
  return `<!doctype html>
<html lang="ar" dir="rtl">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Haven Team — Access Denied</title>
    <style>
      * { box-sizing: border-box; }
      body {
        margin: 0;
        min-height: 100vh;
        display: flex;
        align-items: center;
        justify-content: center;
        background: radial-gradient(circle at top, #0f172a 0%, #06080b 65%);
        color: #f1f5f9;
        font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
        padding: 24px;
      }
      .card {
        width: 100%;
        max-width: 460px;
        background: rgba(11, 15, 22, 0.92);
        border: 1px solid rgba(59, 130, 246, 0.25);
        border-radius: 18px;
        padding: 36px 32px;
        text-align: center;
        box-shadow: 0 28px 80px rgba(0, 0, 0, 0.7);
      }
      .badge {
        display: inline-block;
        font-family: ui-monospace, monospace;
        font-size: 11px;
        letter-spacing: 0.16em;
        color: #60a5fa;
        text-transform: uppercase;
        margin-bottom: 14px;
      }
      h1 { margin: 0 0 12px; font-size: 22px; font-weight: 800; color: #ffffff; }
      p { margin: 0; font-size: 14px; line-height: 1.7; color: #94a3b8; }
      .code {
        margin-top: 22px;
        padding: 12px 14px;
        border-radius: 10px;
        background: #06080b;
        border: 1px solid rgba(255, 255, 255, 0.08);
        font-family: ui-monospace, monospace;
        font-size: 12px;
        color: #93c5fd;
        direction: ltr;
      }
    </style>
  </head>
  <body>
    <div class="card">
      <div class="badge">HAVEN TEAM</div>
      <h1>الوصول المباشر للكود محظور</h1>
      <p>هذا السكربت محمي بنظام <strong>Haven Team</strong>.</p>
      <div class="code">HTTP 403 · ACCESS DENIED</div>
    </div>
  </body>
</html>`;
}
