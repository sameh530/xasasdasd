import test from 'node:test';
import assert from 'node:assert/strict';
import { LivePlayerCommandBus } from './playerBus.ts';

test('LivePlayerCommandBus delivers kick command instantaneously by sessionId', async () => {
  const bus = new LivePlayerCommandBus();
  const started = Date.now();

  const pending = bus.waitForCommand(
    {
      sessionId: 'ses_111122223333',
      scriptId: 'scr_aaaa1111bbbb',
      keyId: null,
      hwidHash: 'hwid_abc',
      robloxUserId: '1543895202',
    },
    10_000
  );

  assert.equal(bus.isSessionConnected('ses_111122223333'), true);
  assert.equal(bus.activeCount(), 1);

  const delivered = bus.dispatchBySession(
    'ses_111122223333',
    'kick',
    'تم إيقاف الجلسة فوراً'
  );
  assert.equal(delivered, 1);

  const result = await pending;
  assert.equal(result.action, 'kick');
  assert.equal(result.reason, 'تم إيقاف الجلسة فوراً');
  assert.ok(Date.now() - started < 500);
  assert.equal(bus.activeCount(), 0);
});

test('LivePlayerCommandBus dispatches ban by robloxUserId or deviceHash respecting script scope', async () => {
  const bus = new LivePlayerCommandBus();

  const waitScriptA = bus.waitForCommand(
    {
      sessionId: 'ses_aaaa11112222',
      scriptId: 'scr_script_a',
      keyId: 'key_111122223333',
      hwidHash: 'dev_hash_1',
      robloxUserId: '555000111',
    },
    10_000
  );

  const waitScriptB = bus.waitForCommand(
    {
      sessionId: 'ses_bbbb11112222',
      scriptId: 'scr_script_b',
      keyId: null,
      hwidHash: 'dev_hash_1',
      robloxUserId: '555000111',
    },
    10_000
  );

  // Script-scoped ban only kicks script A
  const countA = bus.dispatchByUserOrDevice(
    { robloxUserId: '555000111', scriptId: 'scr_script_a' },
    'kick',
    'Banned from Script A'
  );
  assert.equal(countA, 1);
  const resA = await waitScriptA;
  assert.equal(resA.action, 'kick');
  assert.equal(resA.reason, 'Banned from Script A');
  assert.equal(bus.activeCount(), 1);

  // Global ban by deviceHash kicks script B immediately
  const countB = bus.dispatchByUserOrDevice(
    { deviceHash: 'dev_hash_1', scriptId: 'all' },
    'kick',
    'Global ban'
  );
  assert.equal(countB, 1);
  const resB = await waitScriptB;
  assert.equal(resB.action, 'kick');
  assert.equal(resB.reason, 'Global ban');
  assert.equal(bus.activeCount(), 0);
});

test('LivePlayerCommandBus dispatches key revocation and script disable immediately', async () => {
  const bus = new LivePlayerCommandBus();

  const wKey = bus.waitForCommand(
    {
      sessionId: 'ses_cccc11112222',
      scriptId: 'scr_1',
      keyId: 'key_999988887777',
      hwidHash: 'h1',
      robloxUserId: '101',
    },
    10_000
  );
  const wScript = bus.waitForCommand(
    {
      sessionId: 'ses_dddd11112222',
      scriptId: 'scr_2',
      keyId: null,
      hwidHash: 'h2',
      robloxUserId: '202',
    },
    10_000
  );

  assert.equal(bus.dispatchByKey('key_999988887777', 'revoke', 'Key disabled'), 1);
  assert.equal(bus.dispatchByScript('scr_2', 'revoke', 'Script disabled'), 1);

  assert.deepEqual(await wKey, { action: 'revoke', reason: 'Key disabled' });
  assert.deepEqual(await wScript, { action: 'revoke', reason: 'Script disabled' });
  assert.equal(bus.activeCount(), 0);
});

test('LivePlayerCommandBus resolves cleanly with ok on timeout or client abort', async () => {
  const bus = new LivePlayerCommandBus();

  const ac = new AbortController();
  const abortedWait = bus.waitForCommand(
    {
      sessionId: 'ses_eeee11112222',
      scriptId: 'scr_1',
      keyId: null,
      hwidHash: 'h3',
      robloxUserId: '303',
    },
    10_000,
    ac.signal
  );
  ac.abort();
  assert.deepEqual(await abortedWait, { action: 'ok' });
  assert.equal(bus.activeCount(), 0);

  const timedOutWait = bus.waitForCommand(
    {
      sessionId: 'ses_ffff11112222',
      scriptId: 'scr_1',
      keyId: null,
      hwidHash: 'h4',
      robloxUserId: '404',
    },
    260
  );
  assert.deepEqual(await timedOutWait, { action: 'ok' });
  assert.equal(bus.activeCount(), 0);
});

test('LivePlayerCommandBus delivers in-game notifications live and queues notifications during reconnect gaps', async () => {
  const bus = new LivePlayerCommandBus();

  // 1. Live delivery when session is actively long-polling
  const liveWait = bus.waitForCommand(
    {
      sessionId: 'ses_notify_live1',
      scriptId: 'scr_1',
      keyId: null,
      hwidHash: 'h1',
      robloxUserId: '111',
    },
    10_000
  );
  const liveDelivery = bus.dispatchNotifyToSession(
    'ses_notify_live1',
    'Haven hub',
    'تحديث جديد خلال 5 دقائق'
  );
  assert.deepEqual(liveDelivery, { deliveredLive: true, queued: false });
  assert.deepEqual(await liveWait, {
    action: 'notify',
    title: 'Haven hub',
    reason: 'تحديث جديد خلال 5 دقائق',
  });

  // 2. Queued delivery when player is between long-polls
  const queuedDelivery = bus.dispatchNotifyToSession(
    'ses_notify_gap1',
    'تحذير',
    'لا تقم بمشاركة مفتاحك'
  );
  assert.deepEqual(queuedDelivery, { deliveredLive: false, queued: true });

  const nextWait = await bus.waitForCommand(
    {
      sessionId: 'ses_notify_gap1',
      scriptId: 'scr_1',
      keyId: null,
      hwidHash: 'h2',
      robloxUserId: '222',
    },
    10_000
  );
  assert.deepEqual(nextWait, {
    action: 'notify',
    title: 'تحذير',
    reason: 'لا تقم بمشاركة مفتاحك',
  });
});

test('LivePlayerCommandBus broadcasts in-game notifications by script scope and fallback online sessions', async () => {
  const bus = new LivePlayerCommandBus();

  const wA = bus.waitForCommand(
    {
      sessionId: 'ses_bc_a',
      scriptId: 'scr_mm2',
      keyId: null,
      hwidHash: 'ha',
      robloxUserId: '10',
    },
    10_000
  );
  const wB = bus.waitForCommand(
    {
      sessionId: 'ses_bc_b',
      scriptId: 'scr_bf',
      keyId: null,
      hwidHash: 'hb',
      robloxUserId: '20',
    },
    10_000
  );

  // Script-scoped broadcast hits scr_mm2 + queues offline fallback ses_bc_gap
  const scoped = bus.dispatchBroadcast({
    scriptId: 'scr_mm2',
    title: 'MM2 Update',
    message: 'New silent aim patch is live!',
    fallbackSessionIds: ['ses_bc_a', 'ses_bc_gap'],
  });
  assert.deepEqual(scoped, { deliveredLiveCount: 1, queuedCount: 1 });
  assert.deepEqual(await wA, {
    action: 'notify',
    title: 'MM2 Update',
    reason: 'New silent aim patch is live!',
  });
  assert.deepEqual(bus.consumePendingNotification('ses_bc_gap'), {
    title: 'MM2 Update',
    message: 'New silent aim patch is live!',
  });
  assert.equal(bus.activeCount(), 1);

  // Global broadcast hits remaining connected player on scr_bf
  const globalRes = bus.dispatchBroadcast({
    scriptId: 'all',
    title: 'Haven hub',
    message: 'Welcome everyone!',
  });
  assert.deepEqual(globalRes, { deliveredLiveCount: 1, queuedCount: 0 });
  assert.deepEqual(await wB, {
    action: 'notify',
    title: 'Haven hub',
    reason: 'Welcome everyone!',
  });
});

