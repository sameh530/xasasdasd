import type { NextFunction, Request, Response } from 'express';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/**
 * Recursively detects MongoDB operator injection keys ($gt, $ne, $where, etc.),
 * dotted field-path injection keys, and prototype-pollution keys.
 */
export function containsNoSqlOperators(value: unknown, depth = 0): boolean {
  if (value === null || value === undefined) {
    return false;
  }
  if (depth > 12) {
    // Fail-closed: reject excessively nested objects/arrays to prevent depth bypasses & DoS
    return typeof value === 'object';
  }
  if (Array.isArray(value)) {
    return value.some((item) => containsNoSqlOperators(item, depth + 1));
  }
  if (typeof value === 'object') {
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      if (
        key.startsWith('$') ||
        key.includes('.') ||
        FORBIDDEN_KEYS.has(key)
      ) {
        return true;
      }
      if (containsNoSqlOperators(nested, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

export function noSqlSanitizerMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  if (
    containsNoSqlOperators(req.body) ||
    containsNoSqlOperators(req.query) ||
    containsNoSqlOperators(req.params)
  ) {
    res.status(400).json({ error: 'Invalid characters or operators in request payload' });
    return;
  }
  next();
}

export function validateScriptId(id: string): boolean {
  return /^scr_[a-f0-9]{12}$/.test(id.trim());
}

/**
 * Validates HTTP Host headers against RFC hostname[:port] syntax to prevent
 * Host Header Injection into generated URLs or Lua code.
 */
export function isSafeHostHeader(host: string | undefined): boolean {
  if (!host || typeof host !== 'string') return false;
  const trimmed = host.trim();
  if (trimmed.length === 0 || trimmed.length > 253) return false;
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(?::\d{1,5})?$/.test(
    trimmed
  );
}

export function isAllowedRedirectUri(
  candidate: string,
  expectedBaseOrigin: string
): boolean {
  try {
    const parsedCandidate = new URL(candidate);
    const parsedExpected = new URL(expectedBaseOrigin);
    if (
      parsedCandidate.protocol !== 'https:' &&
      parsedCandidate.protocol !== 'http:'
    ) {
      return false;
    }
    if (parsedCandidate.origin !== parsedExpected.origin) {
      return false;
    }
    const cleanPath = parsedCandidate.pathname.replace(/\/+$/, '');
    return cleanPath === '/auth/discord/callback';
  } catch {
    return false;
  }
}

export function redactConnectionUri(uri: string): string {
  return uri.replace(/(mongodb(?:\+srv)?:\/\/)([^:@/]+):([^@/]+)@/i, '$1***:***@');
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAt: number;
  retryAfterSeconds: number;
}

export class SlidingWindowRateLimiter {
  private readonly buckets = new Map<string, { count: number; resetAt: number }>();
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly maxBuckets: number;
  private lastCleanup = Date.now();

  constructor(windowMs: number, maxRequests: number, maxBuckets = 10_000) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxBuckets = maxBuckets;
  }

  check(key: string, now = Date.now()): RateLimitResult {
    // Periodic stale bucket cleanup + hard memory cap to prevent OOM DoS
    if (
      now - this.lastCleanup > Math.min(this.windowMs, 60_000) ||
      this.buckets.size >= this.maxBuckets
    ) {
      for (const [k, bucket] of this.buckets.entries()) {
        if (bucket.resetAt <= now) {
          this.buckets.delete(k);
        }
      }
      while (this.buckets.size >= this.maxBuckets) {
        const oldestKey = this.buckets.keys().next().value;
        if (!oldestKey) break;
        this.buckets.delete(oldestKey);
      }
      this.lastCleanup = now;
    }

    const existing = this.buckets.get(key);
    if (!existing || existing.resetAt <= now) {
      const resetAt = now + this.windowMs;
      this.buckets.set(key, { count: 1, resetAt });
      return {
        allowed: true,
        limit: this.maxRequests,
        remaining: Math.max(0, this.maxRequests - 1),
        resetAt,
        retryAfterSeconds: 0,
      };
    }

    if (existing.count >= this.maxRequests) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((existing.resetAt - now) / 1000)
      );
      return {
        allowed: false,
        limit: this.maxRequests,
        remaining: 0,
        resetAt: existing.resetAt,
        retryAfterSeconds,
      };
    }

    existing.count += 1;
    return {
      allowed: true,
      limit: this.maxRequests,
      remaining: Math.max(0, this.maxRequests - existing.count),
      resetAt: existing.resetAt,
      retryAfterSeconds: 0,
    };
  }
}

function getClientIp(req: Request): string {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  return String(ip).slice(0, 64);
}

export function createRateLimitMiddleware(options: {
  windowMs: number;
  maxRequests: number;
  keyPrefix: string;
}) {
  const limiter = new SlidingWindowRateLimiter(
    options.windowMs,
    options.maxRequests
  );

  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${options.keyPrefix}:${getClientIp(req)}`;
    const result = limiter.check(key);

    res.setHeader('X-RateLimit-Limit', String(result.limit));
    res.setHeader('X-RateLimit-Remaining', String(result.remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(result.resetAt / 1000)));

    if (!result.allowed) {
      res.setHeader('Retry-After', String(result.retryAfterSeconds));
      res.status(429).json({
        error: 'Too many requests. Please slow down and try again shortly.',
      });
      return;
    }

    next();
  };
}

export function securityHeadersMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=()'
  );
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');

  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader(
      'Strict-Transport-Security',
      'max-age=31536000; includeSubDomains'
    );
  }

  // Apply a restrictive policy to the complete origin, not only API endpoints.
  // The site uses self-hosted scripts and Google Fonts; remote images are limited to HTTPS.
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' data: https://fonts.gstatic.com; img-src 'self' data: blob: https:; connect-src 'self' https://discord.com https://discordapp.com; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://discord.com"
  );

  if (req.path.startsWith('/api/auth/') || req.path.startsWith('/api/admin/')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
  }

  next();
}
