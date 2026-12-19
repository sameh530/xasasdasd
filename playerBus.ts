import crypto from 'node:crypto';

export type PlayerCommandAction = 'ok' | 'kick' | 'revoke' | 'notify';

export interface PlayerCommandResult {
  action: PlayerCommandAction;
  reason?: string;
  title?: string;
}

export interface PlayerWaiterMeta {
  sessionId: string;
  scriptId: string;
  keyId: string | null;
  hwidHash: string;
  robloxUserId: string;
}

interface ActiveWaiter extends PlayerWaiterMeta {
  id: string;
  resolve: (result: PlayerCommandResult) => void;
  timer: ReturnType<typeof setTimeout>;
  cleanup: () => void;
}

interface QueuedNotification {
  title: string;
  message: string;
  expiresAt: number;
}

const MAX_ACTIVE_WAITERS = 5_000;
const MAX_QUEUED_SESSIONS = 5_000;
const MAX_QUEUED_PER_SESSION = 5;
const NOTIFICATION_TTL_MS = 60_000;

/**
 * In-memory HTTP Long-Polling Command Bus for live Roblox script sessions.
 *
 * When a Roblox client opens `/v1/heartbeat/:rawId?s=...&lp=1`, the server holds the
 * HTTP request open (up to 24 seconds) and registers a waiter here. The exact instant
 * an admin clicks Kick, Ban, Kill Switch, Pause/Disable Key, Reset HWID, or sends an
 * In-Game Notification/Broadcast — this bus resolves all matching waiters in < 5ms so
 * the Roblox client executes the command immediately instead of waiting 15–30 seconds.
 *
 * Notifications sent during a brief 350ms reconnect gap are buffered in a short-lived
 * per-session queue (60s TTL) and delivered immediately on the next heartbeat.
 */
export class LivePlayerCommandBus {
  private readonly waiters = new Map<string, ActiveWaiter>();
  private readonly pendingNotifications = new Map<string, QueuedNotification[]>();

  private enqueueNotification(
    sessionId: string,
    title: string,
    message: string,
    now = Date.now()
  ): void {
    if (!sessionId) return;
    if (
      !this.pendingNotifications.has(sessionId) &&
      this.pendingNotifications.size >= MAX_QUEUED_SESSIONS
    ) {
      const oldestKey = this.pendingNotifications.keys().next().value;
      if (oldestKey) this.pendingNotifications.delete(oldestKey);
    }
    const existing = (this.pendingNotifications.get(sessionId) || []).filter(
      (n) => n.expiresAt > now
    );
    existing.push({
      title,
      message,
      expiresAt: now + NOTIFICATION_TTL_MS,
    });
    while (existing.length > MAX_QUEUED_PER_SESSION) {
      existing.shift();
    }
    this.pendingNotifications.set(sessionId, existing);
  }

  consumePendingNotification(
    sessionId: string,
    now = Date.now()
  ): { title: string; message: string } | null {
    const list = this.pendingNotifications.get(sessionId);
    if (!list || list.length === 0) return null;
    while (list.length > 0) {
      const next = list.shift()!;
      if (next.expiresAt > now) {
        if (list.length === 0) this.pendingNotifications.delete(sessionId);
        return { title: next.title, message: next.message };
      }
    }
    this.pendingNotifications.delete(sessionId);
    return null;
  }

  clearPendingNotifications(sessionId: string): void {
    this.pendingNotifications.delete(sessionId);
  }

  waitForCommand(
    meta: PlayerWaiterMeta,
    timeoutMs = 24_000,
    signal?: AbortSignal
  ): Promise<PlayerCommandResult> {
    if (signal?.aborted) {
      return Promise.resolve({ action: 'ok' });
    }

    // Deliver any buffered notification immediately without waiting
    const queued = this.consumePendingNotification(meta.sessionId);
    if (queued) {
      return Promise.resolve({
        action: 'notify',
        title: queued.title,
        reason: queued.message,
      });
    }

    // Evict oldest waiter if at safety cap (prevents unbounded memory under DoS)
    if (this.waiters.size >= MAX_ACTIVE_WAITERS) {
      const oldestKey = this.waiters.keys().next().value;
      if (oldestKey) {
        const oldest = this.waiters.get(oldestKey);
        oldest?.cleanup();
        oldest?.resolve({ action: 'ok' });
      }
    }

    // If the same sessionId reconnects before its previous socket closes, release the older waiter cleanly
    for (const existing of this.waiters.values()) {
      if (existing.sessionId === meta.sessionId) {
        existing.cleanup();
        existing.resolve({ action: 'ok' });
      }
    }

    return new Promise<PlayerCommandResult>((resolve) => {
      const id = `pw_${crypto.randomBytes(6).toString('hex')}`;
      let settled = false;

      const finish = (result: PlayerCommandResult) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(result);
      };

      const onAbort = () => {
        finish({ action: 'ok' });
      };

      const timer = setTimeout(() => {
        finish({ action: 'ok' });
      }, Math.max(250, timeoutMs));

      const cleanup = () => {
        clearTimeout(timer);
        this.waiters.delete(id);
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
      };

      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      this.waiters.set(id, {
        ...meta,
        id,
        resolve: finish,
        timer,
        cleanup,
      });
    });
  }

  private dispatchWhere(
    predicate: (waiter: ActiveWaiter) => boolean,
    result: PlayerCommandResult
  ): number {
    const matched: ActiveWaiter[] = [];
    for (const waiter of this.waiters.values()) {
      if (predicate(waiter)) {
        matched.push(waiter);
      }
    }
    for (const waiter of matched) {
      if (result.action === 'kick' || result.action === 'revoke') {
        this.clearPendingNotifications(waiter.sessionId);
      }
      waiter.resolve(result);
    }
    return matched.length;
  }

  dispatchBySession(
    sessionId: string,
    action: Exclude<PlayerCommandAction, 'ok'>,
    reason: string,
    title?: string
  ): number {
    const cleanId = String(sessionId || '').trim();
    if (!cleanId) return 0;
    const delivered = this.dispatchWhere((w) => w.sessionId === cleanId, {
      action,
      reason,
      title,
    });
    if (action === 'notify' && delivered === 0) {
      // Queue briefly so a player reconnecting between long-polls still gets it immediately
      this.enqueueNotification(cleanId, title || 'Haven hub', reason);
    }
    return delivered;
  }

  dispatchNotifyToSession(
    sessionId: string,
    title: string,
    message: string
  ): { deliveredLive: boolean; queued: boolean } {
    const cleanId = String(sessionId || '').trim();
    if (!cleanId) return { deliveredLive: false, queued: false };
    const delivered = this.dispatchWhere((w) => w.sessionId === cleanId, {
      action: 'notify',
      title,
      reason: message,
    });
    if (delivered > 0) {
      return { deliveredLive: true, queued: false };
    }
    this.enqueueNotification(cleanId, title, message);
    return { deliveredLive: false, queued: true };
  }

  dispatchBroadcast(
    input: {
      scriptId?: string | null;
      title: string;
      message: string;
      fallbackSessionIds?: string[];
    }
  ): { deliveredLiveCount: number; queuedCount: number } {
    const scope = String(input.scriptId || 'all').trim();
    const deliveredSessionIds = new Set<string>();
    const matched: ActiveWaiter[] = [];

    for (const waiter of this.waiters.values()) {
      if (scope === 'all' || waiter.scriptId === scope) {
        matched.push(waiter);
        deliveredSessionIds.add(waiter.sessionId);
      }
    }

    for (const waiter of matched) {
      waiter.resolve({
        action: 'notify',
        title: input.title,
        reason: input.message,
      });
    }

    let queuedCount = 0;
    if (Array.isArray(input.fallbackSessionIds)) {
      for (const sid of input.fallbackSessionIds) {
        if (sid && !deliveredSessionIds.has(sid)) {
          this.enqueueNotification(sid, input.title, input.message);
          queuedCount += 1;
        }
      }
    }

    return {
      deliveredLiveCount: matched.length,
      queuedCount,
    };
  }

  dispatchByUserOrDevice(
    input: {
      robloxUserId?: string | null;
      deviceHash?: string | null;
      scriptId?: string | null;
    },
    action: Exclude<PlayerCommandAction, 'ok'>,
    reason: string
  ): number {
    const uid = String(input.robloxUserId || '').trim();
    const hash = String(input.deviceHash || '').trim();
    const scope = String(input.scriptId || 'all').trim();
    if ((!uid || uid === '0') && !hash) return 0;

    return this.dispatchWhere(
      (w) => {
        const scopeMatch = scope === 'all' || w.scriptId === scope;
        if (!scopeMatch) return false;
        const userMatch = Boolean(uid && uid !== '0' && w.robloxUserId === uid);
        const deviceMatch = Boolean(hash && w.hwidHash === hash);
        return userMatch || deviceMatch;
      },
      { action, reason }
    );
  }

  dispatchByKey(
    keyId: string,
    action: Exclude<PlayerCommandAction, 'ok'>,
    reason: string
  ): number {
    const cleanKey = String(keyId || '').trim();
    if (!cleanKey) return 0;
    return this.dispatchWhere((w) => w.keyId === cleanKey, { action, reason });
  }

  dispatchByScript(
    scriptId: string,
    action: Exclude<PlayerCommandAction, 'ok'>,
    reason: string
  ): number {
    const cleanScript = String(scriptId || '').trim();
    if (!cleanScript) return 0;
    return this.dispatchWhere((w) => w.scriptId === cleanScript, { action, reason });
  }

  isSessionConnected(sessionId: string): boolean {
    const cleanId = String(sessionId || '').trim();
    for (const waiter of this.waiters.values()) {
      if (waiter.sessionId === cleanId) return true;
    }
    return false;
  }

  activeCount(): number {
    return this.waiters.size;
  }
}

export const playerCommandBus = new LivePlayerCommandBus();
