export interface ParsedSseMessage {
  event: string;
  data: unknown;
}

/**
 * Pure incremental SSE frame parser.
 * Splits complete "\n\n" frames and retains any incomplete trailing fragment in `rest`.
 */
export function parseSseBuffer(buffer: string): {
  messages: ParsedSseMessage[];
  rest: string;
} {
  const normalized = buffer.replace(/\r\n/g, '\n');
  const blocks = normalized.split('\n\n');
  const rest = blocks.pop() ?? '';
  const messages: ParsedSseMessage[] = [];

  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventName = 'message';
    const dataLines: string[] = [];

    for (const line of block.split('\n')) {
      if (!line || line.startsWith(':')) continue;
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim() || 'message';
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      }
    }

    if (dataLines.length === 0) continue;
    const rawData = dataLines.join('\n');
    try {
      messages.push({ event: eventName, data: JSON.parse(rawData) });
    } catch {
      messages.push({ event: eventName, data: rawData });
    }
  }

  return { messages, rest };
}

export type StreamConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'disconnected';

export interface AdminStreamSubscriptionOptions {
  token: string;
  onEvent: (event: string, data: unknown) => void;
  onStateChange: (state: StreamConnectionState) => void;
  onAuthRevoked: (reason?: string) => void;
  onReconnected?: () => void;
}

/**
 * Opens an authenticated Server-Sent Events stream using Authorization: Bearer
 * (never leaking tokens in URLs) with automatic reconnection and instant revocation handling.
 */
export function connectAdminRealtimeStream(
  options: AdminStreamSubscriptionOptions
): () => void {
  let stopped = false;
  let controller: AbortController | null = null;
  let reconnectTimer: number | null = null;
  let retryAttempt = 0;
  let hasConnectedOnce = false;

  const scheduleReconnect = () => {
    if (stopped) return;
    options.onStateChange('reconnecting');
    const delayMs = Math.min(1500 * Math.pow(2, retryAttempt), 8000);
    retryAttempt = Math.min(retryAttempt + 1, 5);
    reconnectTimer = window.setTimeout(() => {
      void runStream();
    }, delayMs);
  };

  const runStream = async () => {
    if (stopped) return;
    controller = new AbortController();
    options.onStateChange(hasConnectedOnce ? 'reconnecting' : 'connecting');

    try {
      const response = await fetch('/api/admin/stream', {
        method: 'GET',
        credentials: 'include',
        headers: {
          Authorization: `Bearer ${options.token}`,
          Accept: 'text/event-stream',
        },
        cache: 'no-store',
        signal: controller.signal,
      });

      if (response.status === 401 || response.status === 403) {
        stopped = true;
        options.onStateChange('disconnected');
        options.onAuthRevoked('Admin session expired or privileges revoked.');
        return;
      }

      if (!response.ok || !response.body) {
        scheduleReconnect();
        return;
      }

      const wasReconnect = hasConnectedOnce;
      hasConnectedOnce = true;
      retryAttempt = 0;
      options.onStateChange('connected');
      if (wasReconnect && options.onReconnected) {
        options.onReconnected();
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let pending = '';

      while (!stopped) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;

        pending += decoder.decode(value, { stream: true });
        const parsed = parseSseBuffer(pending);
        pending = parsed.rest;

        for (const msg of parsed.messages) {
          if (msg.event === 'auth:revoked') {
            stopped = true;
            options.onStateChange('disconnected');
            const reason =
              typeof msg.data === 'object' &&
              msg.data !== null &&
              'reason' in msg.data &&
              typeof (msg.data as { reason?: unknown }).reason === 'string'
                ? (msg.data as { reason: string }).reason
                : undefined;
            options.onAuthRevoked(reason);
            return;
          }
          options.onEvent(msg.event, msg.data);
        }
      }

      if (!stopped) {
        scheduleReconnect();
      }
    } catch {
      if (!stopped) {
        scheduleReconnect();
      }
    }
  };

  void runStream();

  return () => {
    stopped = true;
    if (reconnectTimer !== null) {
      window.clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    if (controller) {
      controller.abort();
      controller = null;
    }
    options.onStateChange('disconnected');
  };
}
