import crypto from 'node:crypto';

export type AdminRealtimeEventName =
  | 'connected'
  | 'session:upsert'
  | 'session:deleted'
  | 'suspicious:upsert'
  | 'suspicious:deleted'
  | 'log:created'
  | 'logs:cleared'
  | 'ban:created'
  | 'ban:deleted'
  | 'script:changed'
  | 'auth:revoked';

export interface AdminStreamSubscriber {
  id: string;
  discordId: string;
  send: (event: AdminRealtimeEventName, payload: unknown) => void;
  close: () => void;
}

const MAX_ACTIVE_ADMIN_STREAMS = 120;

export class AdminRealtimeHub {
  private readonly clients = new Map<string, AdminStreamSubscriber>();

  subscribe(input: Omit<AdminStreamSubscriber, 'id'>): string {
    if (this.clients.size >= MAX_ACTIVE_ADMIN_STREAMS) {
      const oldestKey = this.clients.keys().next().value;
      if (oldestKey) {
        const oldest = this.clients.get(oldestKey);
        this.clients.delete(oldestKey);
        try {
          oldest?.close();
        } catch {
          // ignore
        }
      }
    }

    const id = `stm_${crypto.randomBytes(6).toString('hex')}`;
    const subscriber: AdminStreamSubscriber = {
      id,
      discordId: input.discordId,
      send: input.send,
      close: input.close,
    };
    this.clients.set(id, subscriber);
    return id;
  }

  unsubscribe(clientId: string): void {
    this.clients.delete(clientId);
  }

  broadcast(event: AdminRealtimeEventName, payload: unknown): void {
    const staleIds: string[] = [];
    for (const [id, client] of this.clients.entries()) {
      try {
        client.send(event, payload);
      } catch {
        staleIds.push(id);
      }
    }
    for (const id of staleIds) {
      this.clients.delete(id);
    }
  }

  /**
   * Immediately notifies and disconnects all live admin streams belonging to a revoked Discord ID.
   */
  revokeDiscordAdmin(
    discordId: string,
    reason = 'Admin privileges have been revoked.'
  ): number {
    const cleanId = String(discordId || '').trim();
    if (!cleanId) return 0;

    let disconnected = 0;
    for (const [id, client] of this.clients.entries()) {
      if (client.discordId === cleanId) {
        try {
          client.send('auth:revoked', { reason, revokedAt: new Date().toISOString() });
        } catch {
          // ignore write error
        }
        try {
          client.close();
        } catch {
          // ignore close error
        }
        this.clients.delete(id);
        disconnected += 1;
      }
    }
    return disconnected;
  }

  size(): number {
    return this.clients.size;
  }
}

export function formatSseFrame(event: string, payload: unknown): string {
  const safeEvent = event.replace(/[\r\n]/g, '');
  const serialized = JSON.stringify(payload);
  return `event: ${safeEvent}\ndata: ${serialized}\n\n`;
}

export const adminRealtimeHub = new AdminRealtimeHub();
