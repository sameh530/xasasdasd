import crypto from 'node:crypto';
import { normalizeDiscordIdInput, type AdminRole } from './havenLogic.ts';

const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const TOKEN_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours
const OAUTH_STATE_TTL_MS = 1000 * 60 * 10; // 10 minutes

const MAX_MAP_ENTRIES = 10_000;

// Single-use OAuth state nonce registry to prevent replay attacks
const consumedOAuthNonces = new Map<string, number>();

// Single-use OIDC id_token hash registry to prevent replay attacks
const consumedIdTokenHashes = new Map<string, number>();

// Server-side revoked session token registry (invalidates tokens on logout)
const revokedSessionJtis = new Map<string, number>();

function pruneBoundedMap(map: Map<string, number>, now: number): void {
  for (const [k, exp] of map.entries()) {
    if (exp <= now) {
      map.delete(k);
    }
  }
  while (map.size >= MAX_MAP_ENTRIES) {
    const oldest = map.keys().next().value;
    if (!oldest) break;
    map.delete(oldest);
  }
}

export interface SessionPayload {
  jti: string;
  discordId: string;
  username: string;
  displayName: string;
  avatarUrl: string | null;
  authMethod: 'discord' | 'owner_key';
  iat: number;
  exp: number;
}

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

function signHmac(data: string): string {
  return base64UrlEncode(
    crypto.createHmac('sha256', SESSION_SECRET).update(data).digest()
  );
}

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function createSessionToken(
  user: Omit<SessionPayload, 'jti' | 'iat' | 'exp'>
): string {
  const now = Date.now();
  const payload: SessionPayload = {
    ...user,
    jti: crypto.randomBytes(16).toString('hex'),
    iat: now,
    exp: now + TOKEN_TTL_MS,
  };
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = signHmac(`session.${encoded}`);
  return `${encoded}.${sig}`;
}

export function revokeSessionToken(token: string): boolean {
  const verified = verifySessionToken(token);
  if (!verified) return false;
  const now = Date.now();
  pruneBoundedMap(revokedSessionJtis, now);
  revokedSessionJtis.set(verified.jti, verified.exp);
  return true;
}

export function verifySessionToken(token: string): SessionPayload | null {
  if (!token || typeof token !== 'string' || token.length > 4096) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = signHmac(`session.${encoded}`);
  if (!safeEqualString(sig, expectedSig)) return null;

  try {
    const parsed = JSON.parse(base64UrlDecode(encoded)) as SessionPayload;
    const now = Date.now();
    pruneBoundedMap(revokedSessionJtis, now);
    if (
      !parsed ||
      typeof parsed.jti !== 'string' ||
      !/^[a-f0-9]{32}$/.test(parsed.jti) ||
      revokedSessionJtis.has(parsed.jti) ||
      typeof parsed.discordId !== 'string' ||
      !/^\d{17,20}$/.test(parsed.discordId) ||
      typeof parsed.username !== 'string' ||
      typeof parsed.displayName !== 'string' ||
      (parsed.authMethod !== 'discord' && parsed.authMethod !== 'owner_key') ||
      typeof parsed.iat !== 'number' ||
      typeof parsed.exp !== 'number' ||
      parsed.exp < now ||
      parsed.iat > now + 60_000
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function generatePkcePair(): { codeVerifier: string; codeChallenge: string } {
  const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
  const codeChallenge = base64UrlEncode(
    crypto.createHash('sha256').update(codeVerifier).digest()
  );
  return { codeVerifier, codeChallenge };
}

export function createOAuthState(redirectUri: string, oidcNonce?: string): string {
  const payload: {
    nonce: string;
    redirectUri: string;
    oidcNonce?: string;
    exp: number;
  } = {
    nonce: crypto.randomBytes(16).toString('hex'),
    redirectUri,
    exp: Date.now() + OAUTH_STATE_TTL_MS,
  };
  if (oidcNonce) {
    payload.oidcNonce = oidcNonce;
  }
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = signHmac(`oauth.${encoded}`);
  return `${encoded}.${sig}`;
}

function parseOAuthState(
  state: string,
  consume: boolean
): { valid: boolean; redirectUri?: string; oidcNonce?: string } {
  if (!state || typeof state !== 'string' || state.length > 2048) {
    return { valid: false };
  }
  const parts = state.split('.');
  if (parts.length !== 2) return { valid: false };
  const [encoded, sig] = parts;
  const expected = signHmac(`oauth.${encoded}`);
  if (!safeEqualString(sig, expected)) return { valid: false };

  try {
    const parsed = JSON.parse(base64UrlDecode(encoded)) as {
      nonce?: string;
      redirectUri?: string;
      oidcNonce?: string;
      exp?: number;
    };
    const now = Date.now();
    pruneBoundedMap(consumedOAuthNonces, now);

    if (
      !parsed.nonce ||
      typeof parsed.nonce !== 'string' ||
      !parsed.exp ||
      parsed.exp < now ||
      !parsed.redirectUri ||
      consumedOAuthNonces.has(parsed.nonce)
    ) {
      return { valid: false };
    }

    if (consume) {
      // Consume nonce so state cannot be replayed
      consumedOAuthNonces.set(parsed.nonce, parsed.exp);
    }
    return {
      valid: true,
      redirectUri: parsed.redirectUri,
      oidcNonce: typeof parsed.oidcNonce === 'string' ? parsed.oidcNonce : undefined,
    };
  } catch {
    return { valid: false };
  }
}

export function peekOAuthState(
  state: string
): { valid: boolean; redirectUri?: string; oidcNonce?: string } {
  return parseOAuthState(state, false);
}

export function verifyOAuthState(
  state: string
): { valid: boolean; redirectUri?: string; oidcNonce?: string } {
  return parseOAuthState(state, true);
}

export function isDiscordConfigured(): boolean {
  return Boolean(
    process.env.DISCORD_CLIENT_ID?.trim() &&
      process.env.DISCORD_CLIENT_SECRET?.trim()
  );
}

const MIN_OWNER_ACCESS_KEY_LEN = 12;

export function isOwnerKeyConfigured(
  envKey: string | undefined = process.env.ADMIN_ACCESS_KEY
): boolean {
  return Boolean(envKey && envKey.trim().length >= MIN_OWNER_ACCESS_KEY_LEN);
}

export function verifyOwnerAccessKey(
  providedKey: string,
  envKey: string | undefined = process.env.ADMIN_ACCESS_KEY
): boolean {
  if (!isOwnerKeyConfigured(envKey)) return false;
  if (typeof providedKey !== 'string') return false;
  const trimmedProvided = providedKey.trim();
  const trimmedExpected = envKey!.trim();
  if (trimmedProvided.length < MIN_OWNER_ACCESS_KEY_LEN || trimmedProvided.length > 256) {
    return false;
  }
  const hashProvided = crypto.createHash('sha256').update(trimmedProvided).digest();
  const hashExpected = crypto.createHash('sha256').update(trimmedExpected).digest();
  return crypto.timingSafeEqual(hashProvided, hashExpected);
}

export function getDiscordApiBases(
  proxyEnv: string | undefined = process.env.DISCORD_API_BASE
): string[] {
  const defaults = [
    'https://discord.com/api/v10',
    'https://canary.discord.com/api/v10',
    'https://ptb.discord.com/api/v10',
  ];
  const rawProxy = proxyEnv?.trim();
  if (!rawProxy) return defaults;

  try {
    const parsed = new URL(rawProxy);
    if (parsed.protocol === 'https:' && !parsed.username && !parsed.password) {
      const normalized = rawProxy.replace(/\/+$/, '');
      return [normalized, ...defaults];
    }
  } catch {
    // Ignore malformed proxy URL and use safe defaults
  }
  return defaults;
}

export function getAppBaseUrl(): string {
  const envUrl =
    process.env.APP_URL?.trim() || process.env.RENDER_EXTERNAL_URL?.trim();
  if (envUrl && envUrl !== 'MY_APP_URL') {
    return envUrl.replace(/\/+$/, '');
  }
  return 'http://localhost:3000';
}

export function getDiscordRedirectUri(): string {
  return `${getAppBaseUrl()}/auth/discord/callback`;
}

export function buildDiscordAvatarUrl(
  discordId: string,
  avatarHash: string | null | undefined
): string | null {
  if (!avatarHash) return null;
  if (!/^\d{17,20}$/.test(discordId)) return null;
  if (!/^[a-zA-Z0-9_]+$/.test(avatarHash)) return null;
  const ext = avatarHash.startsWith('a_') ? 'gif' : 'png';
  return `https://cdn.discordapp.com/avatars/${discordId}/${avatarHash}.${ext}?size=128`;
}

export interface DiscordUserResponse {
  id: string;
  username: string;
  global_name?: string | null;
  avatar?: string | null;
}

export class DiscordOAuthError extends Error {
  public readonly userMessage: string;
  public readonly httpStatus: number;

  constructor(internalMessage: string, userMessage: string, httpStatus = 500) {
    super(internalMessage);
    this.name = 'DiscordOAuthError';
    this.userMessage = userMessage;
    this.httpStatus = httpStatus;
  }
}

export interface DiscordJwk {
  kty: string;
  kid?: string;
  use?: string;
  alg?: string;
  n: string;
  e: string;
}

// Public RSA verification key published openly at https://discord.com/api/oauth2/keys.
// Used ONLY as a read-only fallback if Render's shared IP is rate-limited while fetching JWKS.
const DISCORD_FALLBACK_JWKS: DiscordJwk[] = [
  {
    kty: 'RSA',
    use: 'sig',
    kid: 'yQ5JCk8zI3K1iz8pL4Ul6GyGzlNbP00rQZaR7VdoEtU',
    alg: 'RS256',
    n: '5RX-LybarBqiIlmkyxDDgu_umpGCIRHUwa8uzaeh4aTJvwbjmpf9HOlDVgDNfzq8L6snS1_nTf3D4zNF8Ixn_ELs19n9lsmEySUH79_0Xr_v9hmTvmk1665rmNpwu2VcIhPIuf8k2gM3ytztyyjQ1W0rAxZ0ulCdG0XP0epJx_iEKp6A7pzHljDa2r5c_fykg41JOlxmiYH4TvLpFuMOcb8QH3IG7tLxyT-kxmXKBKDJuVBX-_yplSPqXJLZfRS6eqBwMb7hZ0UUVK7ka2YIIzpjzemUyyepN57NDPC4MYk-wg6IPP1_ro0wQkA-3rfAbg0ZsfxtlbWHHOYkF7LQNtlx_xK2c9dO_7-wW2LlwVupyBPQBoUIWeTY9MQu0vgsZssexrIXm9iGE_agqudYcSw0KuDNeLMWe3cCze778nqrrT1aKl1GccpB4epoumtwbo5xzyagXn9eZ0DKDHIl5ePAmnhHM2YTKw4aI-aRVa4i8xoSWd7SPiZcqajhGmWr9fUI6J56cD-k4bO3y0_CvckvPP88g4QUterBXfGOTOMm2_93bxAk_kx5ndNaR8ccsfVBYxj2PPGfec4eYjxo_y7m8O2J2859YokrAfkEUC1jJYrjDbbBGiOtXBR-usQIIHMcs5TP4fDVNFYoxRgQpYosgwjkeDJvUyZPcYYR9KU',
    e: 'AQAB',
  },
];

let cachedDiscordJwks: { keys: DiscordJwk[]; fetchedAt: number } | null = null;
const JWKS_CACHE_TTL_MS = 1000 * 60 * 60; // 1 hour

async function loadDiscordJwks(forceRefresh = false): Promise<DiscordJwk[]> {
  const now = Date.now();
  if (
    !forceRefresh &&
    cachedDiscordJwks &&
    now - cachedDiscordJwks.fetchedAt < JWKS_CACHE_TTL_MS &&
    cachedDiscordJwks.keys.length > 0
  ) {
    return cachedDiscordJwks.keys;
  }

  for (const base of getDiscordApiBases()) {
    try {
      const res = await fetch(`${base}/oauth2/keys`, {
        headers: {
          Accept: 'application/json',
          'User-Agent': 'HavenHub/1.0 (+https://discord.com)',
        },
      });
      if (!res.ok) continue;
      const data = (await res.json()) as { keys?: DiscordJwk[] };
      if (Array.isArray(data.keys) && data.keys.length > 0) {
        cachedDiscordJwks = { keys: data.keys, fetchedAt: now };
        return data.keys;
      }
    } catch {
      // Try next base or fallback JWKS
    }
  }

  return cachedDiscordJwks?.keys.length ? cachedDiscordJwks.keys : DISCORD_FALLBACK_JWKS;
}

function base64UrlToBuffer(input: string): Buffer {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

export interface DiscordProfileHint {
  username?: string;
  global_name?: string | null;
  avatar?: string | null;
}

function sanitizeDisplayString(val: unknown, maxLen = 64): string {
  if (typeof val !== 'string') return '';
  return val.replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, maxLen);
}

/**
 * Cryptographically verifies a Discord OpenID Connect RS256 id_token JWT locally
 * on the server without needing any outbound token exchange call from Render's IP.
 */
export async function verifyDiscordIdToken(
  idToken: string,
  expectedClientId: string,
  expectedNonce?: string,
  profileHint?: DiscordProfileHint,
  jwksOverride?: DiscordJwk[]
): Promise<DiscordUserResponse> {
  if (!idToken || typeof idToken !== 'string' || idToken.length > 8192) {
    throw new DiscordOAuthError('Invalid id_token format', 'Invalid Discord ID token.', 401);
  }
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new DiscordOAuthError('Malformed JWT structure', 'Invalid Discord ID token.', 401);
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  let header: { alg?: string; kid?: string; typ?: string };
  let payload: {
    iss?: string;
    sub?: string;
    aud?: string | string[];
    exp?: number;
    iat?: number;
    nonce?: string;
    preferred_username?: string;
    name?: string;
    nickname?: string;
  };

  try {
    header = JSON.parse(base64UrlDecode(headerB64));
    payload = JSON.parse(base64UrlDecode(payloadB64));
  } catch {
    throw new DiscordOAuthError('Unable to decode JWT segments', 'Invalid Discord ID token.', 401);
  }

  // Strictly enforce RS256 to prevent alg:none and symmetric key confusion
  if (header.alg !== 'RS256') {
    throw new DiscordOAuthError(
      `Unsupported JWT algorithm: ${String(header.alg)}`,
      'Invalid Discord token algorithm.',
      401
    );
  }

  // Resolve matching RSA public key (refresh JWKS once if kid is not yet cached)
  let jwks = jwksOverride ?? (await loadDiscordJwks(false));
  let matchedKey =
    (header.kid ? jwks.find((k) => k.kid === header.kid && k.kty === 'RSA') : undefined) ||
    (!header.kid ? jwks.find((k) => k.kty === 'RSA') : undefined);

  if (!matchedKey && !jwksOverride) {
    jwks = await loadDiscordJwks(true);
    matchedKey =
      (header.kid ? jwks.find((k) => k.kid === header.kid && k.kty === 'RSA') : undefined) ||
      DISCORD_FALLBACK_JWKS.find((k) => k.kid === header.kid && k.kty === 'RSA');
  }

  if (!matchedKey) {
    throw new DiscordOAuthError(
      'No matching Discord RSA public key found for JWT kid',
      'Unable to verify Discord signature key.',
      401
    );
  }

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'utf8');
  const signatureBytes = base64UrlToBuffer(signatureB64);

  let signatureValid = false;
  try {
    const publicKey = crypto.createPublicKey({
      key: {
        kty: 'RSA',
        n: matchedKey.n,
        e: matchedKey.e,
      },
      format: 'jwk',
    });
    signatureValid = crypto.verify('RSA-SHA256', signingInput, publicKey, signatureBytes);
  } catch {
    signatureValid = false;
  }

  if (!signatureValid) {
    throw new DiscordOAuthError(
      'Discord ID token RS256 signature verification failed',
      'Discord token signature verification failed.',
      401
    );
  }

  // Validate issuer, audience, timestamps, nonce, subject Snowflake ID, and single-use replay
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.iss !== 'https://discord.com') {
    throw new DiscordOAuthError('Invalid JWT issuer', 'Invalid Discord token issuer.', 401);
  }

  const audValid = Array.isArray(payload.aud)
    ? payload.aud.includes(expectedClientId)
    : payload.aud === expectedClientId;
  if (!audValid) {
    throw new DiscordOAuthError('Invalid JWT audience', 'Discord token audience mismatch.', 401);
  }

  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new DiscordOAuthError('Expired Discord ID token', 'Discord login token expired.', 401);
  }

  if (
    typeof payload.iat !== 'number' ||
    payload.iat > nowSec + 60 ||
    nowSec - payload.iat > 900
  ) {
    throw new DiscordOAuthError('Stale or future Discord ID token', 'Discord login token is stale.', 401);
  }

  if (
    expectedNonce &&
    (typeof payload.nonce !== 'string' || !safeEqualString(payload.nonce, expectedNonce))
  ) {
    throw new DiscordOAuthError('OIDC nonce missing or mismatched', 'Discord login verification mismatch.', 401);
  }

  if (typeof payload.sub !== 'string' || !/^\d{17,20}$/.test(payload.sub)) {
    throw new DiscordOAuthError('Invalid Discord sub Snowflake ID', 'Invalid Discord user ID.', 401);
  }

  // Prevent replay of the same id_token
  const nowMs = Date.now();
  pruneBoundedMap(consumedIdTokenHashes, nowMs);
  const tokenHash = crypto.createHash('sha256').update(idToken).digest('hex');
  if (consumedIdTokenHashes.has(tokenHash)) {
    throw new DiscordOAuthError('Replayed Discord ID token', 'This Discord login token was already used.', 401);
  }
  consumedIdTokenHashes.set(tokenHash, Math.max(nowMs + 60_000, payload.exp * 1000));

  const username =
    sanitizeDisplayString(payload.preferred_username) ||
    sanitizeDisplayString(profileHint?.username) ||
    `user_${payload.sub.slice(-6)}`;
  const displayName =
    sanitizeDisplayString(payload.name) ||
    sanitizeDisplayString(payload.nickname) ||
    sanitizeDisplayString(profileHint?.global_name) ||
    username;
  const rawAvatar =
    typeof profileHint?.avatar === 'string' && /^[a-zA-Z0-9_]+$/.test(profileHint.avatar)
      ? profileHint.avatar
      : null;

  return {
    id: payload.sub,
    username,
    global_name: displayName,
    avatar: rawAvatar,
  };
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function exchangeDiscordCode(
  code: string,
  redirectUri: string,
  codeVerifier?: string,
  expectedNonce?: string
): Promise<DiscordUserResponse> {
  const clientId = process.env.DISCORD_CLIENT_ID?.trim();
  const clientSecret = process.env.DISCORD_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) {
    throw new DiscordOAuthError(
      'Discord OAuth is not configured on the server',
      'Discord OAuth is not configured on the server.',
      503
    );
  }

  const params: Record<string, string> = {
    client_id: clientId,
    client_secret: clientSecret,
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
  };
  if (codeVerifier && codeVerifier.length >= 32 && codeVerifier.length <= 128) {
    params.code_verifier = codeVerifier;
  }
  const body = new URLSearchParams(params);

  const apiBases = getDiscordApiBases();
  let tokenRes: Response | null = null;
  let activeBase = apiBases[0];

  for (const base of apiBases) {
    activeBase = base;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      tokenRes = await fetch(`${base}/oauth2/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
          'User-Agent': 'HavenHub/1.0 (+https://discord.com)',
        },
        body: body.toString(),
      });
      if (tokenRes.status !== 429) {
        break;
      }
      const retryHeader = Number(tokenRes.headers.get('retry-after') || '0');
      if (attempt === 0 && Number.isFinite(retryHeader) && retryHeader > 0 && retryHeader <= 3.5) {
        await sleepMs(Math.ceil(retryHeader * 1000) + 150);
        continue;
      }
      break;
    }
    if (tokenRes && tokenRes.status !== 429) {
      break;
    }
  }

  if (!tokenRes || !tokenRes.ok) {
    const status = tokenRes?.status ?? 502;
    let oauthErrCode = '';
    try {
      const errBody = tokenRes ? ((await tokenRes.json()) as { error?: string }) : null;
      oauthErrCode = typeof errBody?.error === 'string' ? errBody.error : '';
    } catch {
      // Non-JSON response
    }

    console.warn(
      `[DiscordAuth] Token exchange failed: HTTP ${status}${oauthErrCode ? ` (${oauthErrCode})` : ''}`
    );

    if (status === 401 || oauthErrCode === 'invalid_client') {
      throw new DiscordOAuthError(
        `Discord invalid_client (${status})`,
        'Invalid Discord Client Secret or Client ID — please verify DISCORD_CLIENT_SECRET in Render Environment.',
        401
      );
    }
    if (status === 429) {
      throw new DiscordOAuthError(
        'Discord rate limited token exchange (429)',
        'خادم Render مقيّد مؤقتاً من Discord (429). تأكد من تفعيل خيار Public Client في إعدادات OAuth2 بتطبيق Discord أو استخدم مفتاح المالك.',
        429
      );
    }
    if (status === 400 || oauthErrCode === 'invalid_grant') {
      throw new DiscordOAuthError(
        `Discord invalid_grant (${status})`,
        'انتهت صلاحية رمز التحقق أو رابط العودة غير مطابق. يرجى المحاولة مرة أخرى.',
        400
      );
    }
    throw new DiscordOAuthError(
      `Discord token exchange failed (${status})`,
      `Discord authentication failed (HTTP ${status}).`,
      502
    );
  }

  const tokenData = (await tokenRes.json()) as {
    access_token?: string;
    id_token?: string;
  };
  if (tokenData.id_token) {
    // Never downgrade an invalid OIDC response to a weaker profile-only check.
    return await verifyDiscordIdToken(tokenData.id_token, clientId, expectedNonce);
  }

  if (!tokenData.access_token) {
    throw new DiscordOAuthError(
      'Discord response missing access_token',
      'Discord authentication failed: missing access token.',
      502
    );
  }

  const userRes = await fetch(`${activeBase}/users/@me`, {
    headers: {
      Authorization: `Bearer ${tokenData.access_token}`,
      Accept: 'application/json',
      'User-Agent': 'HavenHub/1.0 (+https://discord.com)',
    },
  });

  if (!userRes.ok) {
    console.warn(`[DiscordAuth] User profile fetch failed: HTTP ${userRes.status}`);
    if (userRes.status === 429) {
      throw new DiscordOAuthError(
        'Discord rate limited user fetch (429)',
        'خادم Render مقيّد مؤقتاً من Discord (429). تأكد من تفعيل خيار Public Client في إعدادات OAuth2 بتطبيق Discord أو استخدم مفتاح المالك.',
        429
      );
    }
    throw new DiscordOAuthError(
      `Discord user profile fetch failed (${userRes.status})`,
      `Discord profile request failed (HTTP ${userRes.status}).`,
      502
    );
  }

  const user = (await userRes.json()) as DiscordUserResponse;
  if (!user?.id || !/^\d{17,20}$/.test(user.id)) {
    throw new DiscordOAuthError(
      'Invalid Discord user profile payload',
      'Invalid Discord profile response.',
      502
    );
  }
  return user;
}

export function resolveUserRole(
  discordId: string,
  envAdminIds: string[],
  panelAdmins: Array<{ discordId: string; role: AdminRole }>
): { isAdmin: boolean; role: AdminRole | 'member' } {
  const normalizedId = normalizeDiscordIdInput(discordId);
  if (!/^\d{17,20}$/.test(normalizedId)) {
    return { isAdmin: false, role: 'member' };
  }
  if (envAdminIds.some((id) => normalizeDiscordIdInput(id) === normalizedId)) {
    return { isAdmin: true, role: 'owner' };
  }
  const match = panelAdmins.find(
    (a) => normalizeDiscordIdInput(a.discordId) === normalizedId
  );
  if (match) {
    return {
      isAdmin: true,
      role: match.role === 'owner' ? 'owner' : 'admin',
    };
  }
  return { isAdmin: false, role: 'member' };
}
