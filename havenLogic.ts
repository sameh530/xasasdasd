export type ScriptStatus = 'active' | 'updating' | 'patched';
export type ScriptVisibility = 'public' | 'unlisted' | 'disabled';
export type ScriptCategory = 'universal' | 'combat' | 'roleplay' | 'utility' | 'farming';
export type ScriptProtectionMode = 'shield' | 'keyed';
export type AdminRole = 'owner' | 'admin';

export interface ScriptItem {
  id: string;
  rawId: string;
  slug: string;
  title: string;
  titleEn: string;
  gameName: string;
  category: ScriptCategory;
  version: string;
  status: ScriptStatus;
  visibility: ScriptVisibility;
  protectionMode: ScriptProtectionMode;
  allowedPlaceIds?: string[];
  description: string;
  descriptionEn: string;
  coverKey: 'universal' | 'archipelago' | 'metropolis';
  customCoverUrl?: string;
  code: string;
  codeLength?: number;
  codeDeferred?: boolean;
  hits: number;
  blockedHits?: number;
  createdByDiscordId: string;
  createdAt: string;
  updatedAt: string;
}

export interface ScriptKeyEntry {
  id: string;
  key: string;
  scriptId: string; // 'all' or specific script id
  note: string;
  active: boolean;
  paused?: boolean;
  pausedAt?: string | null;
  pausedRemainingMs?: number | null;
  uses: number;
  maxUses: number | null;
  expiresAt: string | null;
  boundHwidHash?: string | null;
  boundHwidPreview?: string | null;
  hwidBoundAt?: string | null;
  strikes?: number;
  createdByDiscordId: string;
  createdAt: string;
}

export interface AdminEntry {
  discordId: string;
  label: string;
  role: AdminRole;
  source: 'env' | 'panel';
  addedAt: string;
}

export interface AuthUser {
  discordId: string;
  username: string;
  displayName: string;
  avatarUrl: string | null;
  isAdmin: boolean;
  role: AdminRole | 'member';
  authMethod: 'discord' | 'owner_key';
}

export interface RawAccessLog {
  id: string;
  rawId: string;
  slug: string;
  scriptTitle: string;
  clientType: string;
  timestamp: string;
  statusCode: number;
  reason?: string;
}

export type PlayerSessionStatus = 'active' | 'offline' | 'kicked' | 'banned' | 'suspicious';

export interface PlayerSessionEntry {
  id: string;
  robloxUserId: string;
  username: string;
  displayName: string;
  scriptId: string;
  rawId: string;
  scriptTitle: string;
  gameName: string;
  placeId: string;
  jobId: string;
  executor: string;
  devicePreview: string;
  deviceHash?: string;
  keyId?: string | null;
  keyPreview?: string | null;
  runsCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
  status: PlayerSessionStatus;
  forceKick?: boolean;
  kickReason?: string | null;
}

export interface BannedPlayerEntry {
  id: string;
  robloxUserId: string;
  username: string;
  displayName: string;
  deviceHash?: string | null;
  devicePreview?: string | null;
  scriptId: string; // 'all' or specific scriptId
  reason: string;
  bannedByDiscordId: string;
  createdAt: string;
}

export interface SuspiciousPlayerEntry {
  id: string;
  robloxUserId: string;
  username: string;
  displayName: string;
  scriptId: string;
  rawId: string;
  scriptTitle: string;
  gameName: string;
  placeId: string;
  jobId: string;
  executor: string;
  devicePreview: string;
  deviceHash?: string | null;
  reason: string;
  attemptsCount: number;
  firstDetectedAt: string;
  lastDetectedAt: string;
}

const RESERVED_SLUGS = new Set([
  'api',
  'auth',
  'admin',
  'login',
  'raw',
  'loader',
  'v1',
  'health',
  'assets',
  'static',
]);

export function sanitizeSlug(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/\.lua$/i, '')
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

export function validateSlug(slug: string): { valid: boolean; error?: string } {
  const trimmed = slug.trim();
  if (!trimmed) {
    return { valid: false, error: 'Script filename slug is required' };
  }
  if (trimmed.length < 3 || trimmed.length > 64) {
    return { valid: false, error: 'Slug must be between 3 and 64 characters' };
  }
  if (!/^[a-z0-9][a-z0-9-]*[a-z0-9]$/.test(trimmed)) {
    return {
      valid: false,
      error: 'Slug may only contain lowercase English letters, numbers, and hyphens',
    };
  }
  if (trimmed.includes('--')) {
    return { valid: false, error: 'Slug cannot contain consecutive hyphens' };
  }
  if (RESERVED_SLUGS.has(trimmed)) {
    return { valid: false, error: 'This slug is reserved by the platform' };
  }
  return { valid: true };
}

export function validateRawId(rawId: string): boolean {
  return /^[a-f0-9]{8,16}$/.test(rawId.trim().toLowerCase());
}

export function normalizeDiscordIdInput(raw: unknown): string {
  if (raw === null || raw === undefined) return '';
  const str = String(raw)
    // Convert Arabic-Indic (٠-٩) and Eastern Arabic-Indic (۰-۹) digits to ASCII
    .replace(/[\u0660-\u0669]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[\u06F0-\u06F9]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    // Strip invisible Unicode BiDi / zero-width formatting characters
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '')
    .trim();
  const mentionMatch = str.match(/^<@!?(\d{17,20})>$/);
  if (mentionMatch) {
    return mentionMatch[1];
  }
  return str.replace(/\s+/g, '');
}

export function validateDiscordId(id: string): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = normalizeDiscordIdInput(id);
  if (!trimmed) {
    return { valid: false, error: 'Discord ID is required' };
  }
  if (!/^\d{17,20}$/.test(trimmed)) {
    return {
      valid: false,
      error: 'Discord Snowflake ID must be 17 to 20 numeric digits',
    };
  }
  return { valid: true, normalized: trimmed };
}

export function validateScriptKeyFormat(key: string): boolean {
  return /^HV-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(key.trim().toUpperCase());
}

export function validateCustomAccessKey(
  raw: string
): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    return { valid: true, normalized: '' };
  }
  const normalized = trimmed.toUpperCase();
  if (normalized.length < 3 || normalized.length > 64) {
    return {
      valid: false,
      error: 'Custom key must be between 3 and 64 characters',
    };
  }
  if (!/^[A-Z0-9][A-Z0-9._-]*$/.test(normalized)) {
    return {
      valid: false,
      error:
        'Custom key must start with a letter or number and only contain A-Z, 0-9, hyphens (-), underscores (_), or dots (.)',
    };
  }
  return { valid: true, normalized };
}

export function maskAccessKeyPreview(key: string): string | null {
  const clean = String(key || '').trim();
  if (!clean) return null;
  if (clean.length >= 10) {
    return `${clean.slice(0, 5)}••••${clean.slice(-3)}`;
  }
  if (clean.length >= 5) {
    return `${clean.slice(0, 2)}••••${clean.slice(-1)}`;
  }
  return `${clean.slice(0, 1)}••••`;
}

export function parsePlaceIds(raw: string | string[] | undefined): string[] {
  if (!raw) return [];
  const tokens = Array.isArray(raw) ? raw : String(raw).split(/[,\s;]+/);
  const seen = new Set<string>();
  const out: string[] = [];
  for (const token of tokens) {
    const cleaned = String(token).trim();
    if (/^\d{4,18}$/.test(cleaned) && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

export function validateRobloxUserId(id: string): boolean {
  return /^\d{1,20}$/.test(String(id || '').trim());
}

export function sanitizePlayerDisplay(val: unknown, maxLen = 64): string {
  if (typeof val !== 'string') return '';
  return val.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLen);
}

export function sanitizeExecutorName(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const cleaned = raw
    .replace(/[\u0000-\u001F\u007F<>`]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 40);
  if (!cleaned) return '';
  const low = cleaned.toLowerCase();
  if (
    low === 'unknown' ||
    low === 'nil' ||
    low === 'none' ||
    low === 'null' ||
    low === 'roblox' ||
    low === 'roblox executor' ||
    low === 'roblox exploit'
  ) {
    return '';
  }
  return cleaned;
}

export function buildRobloxProfileUrl(robloxUserId: string): string | null {
  const clean = String(robloxUserId || '').trim();
  if (!validateRobloxUserId(clean) || clean === '0') return null;
  return `https://www.roblox.com/users/${clean}/profile`;
}

export function buildRobloxJoinProtocolUrl(placeId: string, jobId: string): string | null {
  const cleanPlace = String(placeId || '').trim();
  const cleanJob = String(jobId || '').trim();
  if (!/^\d{4,18}$/.test(cleanPlace)) return null;
  if (!/^[a-zA-Z0-9_-]{8,64}$/.test(cleanJob)) return null;
  return `roblox://experiences/start?placeId=${cleanPlace}&gameInstanceId=${encodeURIComponent(cleanJob)}`;
}

export function buildRobloxTeleportLua(placeId: string, jobId: string): string | null {
  const cleanPlace = String(placeId || '').trim();
  const cleanJob = String(jobId || '').trim();
  if (!/^\d{4,18}$/.test(cleanPlace)) return null;
  if (!/^[a-zA-Z0-9_-]{8,64}$/.test(cleanJob)) return null;
  return `game:GetService("TeleportService"):TeleportToPlaceInstance(${cleanPlace}, "${cleanJob}", game:GetService("Players").LocalPlayer)`;
}

export function computeExtendedKeyExpiry(
  currentExpiresAt: string | null | undefined,
  paused: boolean | undefined,
  pausedRemainingMs: number | null | undefined,
  addDays: number,
  now = Date.now()
): { expiresAt: string | null; pausedRemainingMs: number | null } {
  const safeDays = Math.max(1, Math.min(3650, Math.floor(addDays)));
  const deltaMs = safeDays * 24 * 60 * 60 * 1000;

  if (paused) {
    const baseRemaining =
      typeof pausedRemainingMs === 'number' && pausedRemainingMs > 0
        ? pausedRemainingMs
        : currentExpiresAt
        ? Math.max(0, new Date(currentExpiresAt).getTime() - now)
        : 0;
    const nextRemaining = baseRemaining + deltaMs;
    return {
      expiresAt: new Date(now + nextRemaining).toISOString(),
      pausedRemainingMs: nextRemaining,
    };
  }

  const currentMs = currentExpiresAt ? new Date(currentExpiresAt).getTime() : NaN;
  const baseMs = Number.isFinite(currentMs) && currentMs > now ? currentMs : now;
  return {
    expiresAt: new Date(baseMs + deltaMs).toISOString(),
    pausedRemainingMs: null,
  };
}

export function computePausedKeyPatch(
  entry: Pick<ScriptKeyEntry, 'paused' | 'expiresAt' | 'pausedRemainingMs'>,
  now = Date.now()
): { paused: boolean; pausedAt: string | null; pausedRemainingMs: number | null; expiresAt: string | null } {
  if (!entry.paused) {
    // Transitioning to PAUSED: freeze remaining duration if expiresAt exists
    let remaining: number | null = null;
    if (entry.expiresAt) {
      const expMs = new Date(entry.expiresAt).getTime();
      if (Number.isFinite(expMs)) {
        remaining = Math.max(0, expMs - now);
      }
    }
    return {
      paused: true,
      pausedAt: new Date(now).toISOString(),
      pausedRemainingMs: remaining,
      expiresAt: entry.expiresAt,
    };
  }

  // Transitioning to RESUMED: restore frozen remaining time from now
  let nextExpiresAt = entry.expiresAt;
  if (typeof entry.pausedRemainingMs === 'number') {
    nextExpiresAt = new Date(now + Math.max(0, entry.pausedRemainingMs)).toISOString();
  }
  return {
    paused: false,
    pausedAt: null,
    pausedRemainingMs: null,
    expiresAt: nextExpiresAt,
  };
}

export function isPlayerSessionOnline(
  session: Pick<PlayerSessionEntry, 'status' | 'lastSeenAt' | 'forceKick'>,
  now = Date.now(),
  ttlMs = 35_000
): boolean {
  if (session.status !== 'active' || session.forceKick) return false;
  const lastMs = new Date(session.lastSeenAt).getTime();
  if (!Number.isFinite(lastMs)) return false;
  return now - lastMs <= ttlMs;
}

export function normalizeBaseUrl(origin: string): string {
  return origin.trim().replace(/\/+$/, '');
}

export function buildRawPath(slug: string, rawId?: string): string {
  const cleanSlug = sanitizeSlug(slug) || 'script';
  if (rawId && rawId.trim()) {
    return `/loader/${rawId.trim().toLowerCase()}/${cleanSlug}.lua`;
  }
  return `/loader/${cleanSlug}.lua`;
}

export function buildRawUrl(origin: string, slug: string, rawId?: string): string {
  const base = normalizeBaseUrl(origin);
  return `${base}${buildRawPath(slug, rawId)}`;
}

export function buildLoadstring(
  origin: string,
  slug: string,
  rawId?: string,
  protectionMode: ScriptProtectionMode = 'shield',
  sampleKey?: string
): string {
  const loaderUrl = buildRawUrl(origin, slug, rawId);
  const loaderCall = `loadstring(game:HttpGet("${loaderUrl}", true))()`;
  if (protectionMode === 'keyed') {
    const keyVal = sampleKey?.trim() || 'YOUR_HAVEN_KEY';
    return `script_key="${keyVal}"\n${loaderCall}`;
  }
  return loaderCall;
}

export function parseEnvAdminIds(rawValue: string | undefined): string[] {
  if (!rawValue) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const token of rawValue.split(/[,\s;]+/)) {
    const cleaned = normalizeDiscordIdInput(token);
    if (validateDiscordId(cleaned).valid && !seen.has(cleaned)) {
      seen.add(cleaned);
      result.push(cleaned);
    }
  }
  return result;
}

export function isAdminDiscordId(
  discordId: string,
  envAdminIds: string[],
  storedAdmins: Pick<AdminEntry, 'discordId'>[]
): boolean {
  const cleaned = normalizeDiscordIdInput(discordId);
  if (!validateDiscordId(cleaned).valid) return false;
  if (envAdminIds.some((id) => normalizeDiscordIdInput(id) === cleaned)) return true;
  return storedAdmins.some((entry) => normalizeDiscordIdInput(entry.discordId) === cleaned);
}

export interface ScriptFilterOptions {
  query: string;
  gameName?: string | 'all';
  category?: ScriptCategory | 'all';
  status: ScriptStatus | 'all';
}

export interface GameGroupSummary {
  gameName: string;
  count: number;
}

export function extractUniqueGames(scripts: ScriptItem[]): GameGroupSummary[] {
  const counts = new Map<string, { label: string; count: number }>();
  for (const script of scripts) {
    const label = script.gameName.trim();
    if (!label) continue;
    const key = label.toLowerCase();
    const existing = counts.get(key);
    if (existing) {
      existing.count += 1;
    } else {
      counts.set(key, { label, count: 1 });
    }
  }
  return Array.from(counts.values())
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .map((entry) => ({ gameName: entry.label, count: entry.count }));
}

export function filterScripts(
  scripts: ScriptItem[],
  options: ScriptFilterOptions
): ScriptItem[] {
  const q = options.query.trim().toLowerCase();
  const targetGame =
    options.gameName && options.gameName !== 'all'
      ? options.gameName.trim().toLowerCase()
      : null;

  return scripts.filter((script) => {
    if (targetGame && script.gameName.trim().toLowerCase() !== targetGame) {
      return false;
    }
    if (
      options.category &&
      options.category !== 'all' &&
      script.category !== options.category
    ) {
      return false;
    }
    if (options.status !== 'all' && script.status !== options.status) {
      return false;
    }
    if (!q) return true;
    return (
      script.title.toLowerCase().includes(q) ||
      script.titleEn.toLowerCase().includes(q) ||
      script.gameName.toLowerCase().includes(q) ||
      script.slug.toLowerCase().includes(q) ||
      script.rawId.toLowerCase().includes(q) ||
      script.description.toLowerCase().includes(q) ||
      script.descriptionEn.toLowerCase().includes(q)
    );
  });
}

export function detectClientType(
  userAgent: string | undefined
): RawAccessLog['clientType'] {
  const ua = (userAgent || '').toLowerCase();
  if (
    ua.includes('roblox') ||
    ua.includes('synapse') ||
    ua.includes('krnl') ||
    ua.includes('fluxus') ||
    ua.includes('delta') ||
    ua.includes('wave') ||
    ua.includes('solara') ||
    ua.includes('executor') ||
    ua.includes('electron') ||
    ua.includes('hydrogen') ||
    ua.includes('codex') ||
    ua.includes('arceus') ||
    ua.includes('swift') ||
    ua.includes('xeno') ||
    ua.includes('awp') ||
    ua.includes('velocity') ||
    ua.includes('seliware')
  ) {
    return 'Roblox Executor';
  }
  if (
    ua.includes('mozilla') ||
    ua.includes('chrome') ||
    ua.includes('safari') ||
    ua.includes('firefox') ||
    ua.includes('edg/')
  ) {
    return 'Browser';
  }
  return 'CLI / Script';
}

export function formatCompactNumber(num: number): string {
  if (num >= 1_000_000) {
    return `${(num / 1_000_000).toFixed(1)}M`;
  }
  if (num >= 1_000) {
    return `${(num / 1_000).toFixed(1)}K`;
  }
  return String(num);
}

export type ScriptSortMode = 'newest' | 'popular' | 'active';

export function sortScripts(
  scripts: ScriptItem[],
  mode: ScriptSortMode
): ScriptItem[] {
  const copy = [...scripts];
  if (mode === 'popular') {
    return copy.sort((a, b) => b.hits - a.hits);
  }
  if (mode === 'active') {
    const rank = (s: ScriptStatus) => (s === 'active' ? 0 : s === 'updating' ? 1 : 2);
    return copy.sort((a, b) => rank(a.status) - rank(b.status) || b.hits - a.hits);
  }
  return copy.sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
  );
}

export function isSafeHttpImageUrl(url: string): boolean {
  const trimmed = url.trim();
  if (!trimmed) return true;
  if (trimmed.length > 512) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'localhost' ||
      host === '0.0.0.0' ||
      host === '[::1]' ||
      host === '::1' ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
      /^\[?(fc|fd|fe80)/i.test(host)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function computeScriptStats(scripts: ScriptItem[]) {
  const totalScripts = scripts.length;
  const activeScripts = scripts.filter(
    (s) => s.status === 'active' && s.visibility !== 'disabled'
  ).length;
  const publicScripts = scripts.filter((s) => s.visibility === 'public').length;
  const totalHits = scripts.reduce((sum, s) => sum + s.hits, 0);
  return { totalScripts, activeScripts, publicScripts, totalHits };
}

export type AnnouncementTone = 'update' | 'maintenance';

export interface PlatformAnnouncement {
  id: string;
  enabled: boolean;
  tone: AnnouncementTone;
  messageAr: string;
  messageEn: string;
  linkLabelAr?: string;
  linkLabelEn?: string;
  linkUrl?: string;
  updatedAt: string;
}

export const DEFAULT_ANNOUNCEMENT: PlatformAnnouncement = {
  id: 'ann_platform_v1',
  enabled: true,
  tone: 'update',
  messageAr: 'إطلاق التحديث الجديد للمنصة — تصفّح أحدث السكربتات المختارة بأداء محسّن.',
  messageEn: 'New platform update is live — browse the latest curated scripts with improved performance.',
  linkLabelAr: 'تصفح السكربتات',
  linkLabelEn: 'Browse scripts',
  linkUrl: '#catalog',
  updatedAt: '2026-11-25T00:00:00.000Z',
};

export function isValidAnnouncementTone(val: unknown): val is AnnouncementTone {
  return val === 'update' || val === 'maintenance';
}

export function isSafeAnnouncementUrl(url: string): boolean {
  const trimmed = url.trim();
  if (!trimmed) return true;
  if (/^#[a-zA-Z][a-zA-Z0-9_-]{0,48}$/.test(trimmed)) return true;
  return isSafeHttpImageUrl(trimmed);
}

export function normalizeAnnouncement(
  raw: Partial<PlatformAnnouncement> | null | undefined
): PlatformAnnouncement {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_ANNOUNCEMENT };
  }
  const safeUrl =
    typeof raw.linkUrl === 'string' && isSafeAnnouncementUrl(raw.linkUrl)
      ? raw.linkUrl.trim().slice(0, 256)
      : '';
  return {
    id:
      typeof raw.id === 'string' && raw.id.trim()
        ? raw.id.trim().slice(0, 64)
        : DEFAULT_ANNOUNCEMENT.id,
    enabled: typeof raw.enabled === 'boolean' ? raw.enabled : DEFAULT_ANNOUNCEMENT.enabled,
    tone: isValidAnnouncementTone(raw.tone) ? raw.tone : 'update',
    messageAr:
      typeof raw.messageAr === 'string'
        ? raw.messageAr.trim().slice(0, 200)
        : DEFAULT_ANNOUNCEMENT.messageAr,
    messageEn:
      typeof raw.messageEn === 'string'
        ? raw.messageEn.trim().slice(0, 200)
        : DEFAULT_ANNOUNCEMENT.messageEn,
    linkLabelAr:
      typeof raw.linkLabelAr === 'string'
        ? raw.linkLabelAr.trim().slice(0, 40)
        : undefined,
    linkLabelEn:
      typeof raw.linkLabelEn === 'string'
        ? raw.linkLabelEn.trim().slice(0, 40)
        : undefined,
    linkUrl: safeUrl || undefined,
    updatedAt:
      typeof raw.updatedAt === 'string' && raw.updatedAt.trim()
        ? raw.updatedAt
        : DEFAULT_ANNOUNCEMENT.updatedAt,
  };
}

export function shouldShowAnnouncement(
  announcement: PlatformAnnouncement | null | undefined,
  dismissedId: string | null | undefined,
  locale: 'ar' | 'en' = 'ar'
): boolean {
  if (!announcement || !announcement.enabled) return false;
  if (dismissedId && dismissedId === announcement.id) return false;
  const msg =
    locale === 'ar'
      ? announcement.messageAr || announcement.messageEn
      : announcement.messageEn || announcement.messageAr;
  return Boolean(msg && msg.trim().length > 0);
}

