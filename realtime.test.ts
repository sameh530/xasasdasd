import test from 'node:test';
import assert from 'node:assert/strict';
import { AdminRealtimeHub, formatSseFrame } from './realtime.ts';

test('AdminRealtimeHub broadcasts live session and log events instantly to all subscribed admins', () => {
  const hub = new AdminRealtimeHub();
  const receivedA: { event: string; payload: unknown }[] = [];
  const receivedB: { event: string; payload: unknown }[] = [];

  const idA = hub.subscribe({
    discordId: '104829384719283712',
    send: (event, payload) => receivedA.push({ event, payload }),
    close: () => {},
  });
  const idB = hub.subscribe({
    discordId: '294810293847561029',
    send: (event, payload) => receivedB.push({ event, payload }),
    close: () => {},
  });

  assert.equal(hub.size(), 2);

  hub.broadcast('session:upsert', { id: 'ses_112233445566', username: 'PlayerOne' });
  hub.broadcast('log:created', { log: { id: 'log_aabbccddee', statusCode: 200 } });

  assert.equal(receivedA.length, 2);
  assert.equal(receivedB.length, 2);
  assert.equal(receivedA[0].event, 'session:upsert');
  assert.equal(receivedB[1].event, 'log:created');

  hub.unsubscribe(idA);
  hub.unsubscribe(idB);
  assert.equal(hub.size(), 0);
});

test('AdminRealtimeHub immediately disconnects and notifies revoked admins while keeping others connected', () => {
  const hub = new AdminRealtimeHub();
  const revokedEvents: string[] = [];
  let revokedClosed = false;
  let ownerClosed = false;

  hub.subscribe({
    discordId: '104829384719283712',
    send: (event) => revokedEvents.push(event),
    close: () => {
      revokedClosed = true;
    },
  });
  hub.subscribe({
    discordId: '999999999999999999',
    send: () => {},
    close: () => {
      ownerClosed = true;
    },
  });

  const kickedCount = hub.revokeDiscordAdmin('104829384719283712', 'Removed by owner');
  assert.equal(kickedCount, 1);
  assert.equal(revokedClosed, true);
  assert.deepEqual(revokedEvents, ['auth:revoked']);
  assert.equal(ownerClosed, false);
  assert.equal(hub.size(), 1);
});

test('AdminRealtimeHub prunes broken subscribers automatically during broadcast', () => {
  const hub = new AdminRealtimeHub();
  hub.subscribe({
    discordId: '104829384719283712',
    send: () => {
      throw new Error('Socket closed');
    },
    close: () => {},
  });

  assert.equal(hub.size(), 1);
  hub.broadcast('log:created', { log: { id: 'log_1122334455' } });
  assert.equal(hub.size(), 0);
});

test('formatSseFrame produces valid Server-Sent Events frames and strips newlines in event names', () => {
  const frame = formatSseFrame('session:upsert\r\ninjected', { ok: true });
  assert.equal(frame, 'event: session:upsertinjected\ndata: {"ok":true}\n\n');
});
