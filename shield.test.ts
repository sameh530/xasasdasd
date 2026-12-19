import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildStage1Bootstrapper,
  buildStage1BootstrapperSource,
  computeClientProof,
  createDeliveryTicket,
  createSessionHeartbeatToken,
  encodeLuaPayload,
  escapeLuaString,
  EXTRACTION_KICK_MESSAGE_AR,
  extractExecutorLabel,
  generateAccessKey,
  inspectDeliveryClient,
  invalidateDeliveryTicket,
  normalizeClientIp,
  resolveExecutorName,
  resolveHardwareIdentity,
  ShieldFirewall,
  Stage1DumpTracker,
  verifyAndConsumeDeliveryTicket,
  verifySessionHeartbeatToken,
} from './shield.ts';
import { validateScriptKeyFormat } from './havenLogic.ts';

test('inspectDeliveryClient blocks browsers, curl, python, and empty user-agents', () => {
  assert.equal(
    inspectDeliveryClient({
      'user-agent':
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36',
      accept: 'text/html,application/xhtml+xml',
      'sec-fetch-mode': 'navigate',
    }).allowed,
    false
  );
  assert.equal(
    inspectDeliveryClient({
      'user-agent': 'Mozilla/5.0 Chrome/126.0',
    }).isBrowser,
    true
  );
  assert.equal(
    inspectDeliveryClient({ 'user-agent': 'curl/8.5.0', accept: '*/*' }).allowed,
    false
  );
  assert.equal(
    inspectDeliveryClient({ 'user-agent': 'python-requests/2.31.0' }).allowed,
    false
  );
  assert.equal(inspectDeliveryClient({}).allowed, false);

  // Even a spoofed Roblox UA fails if browser Sec-Fetch headers are present
  assert.equal(
    inspectDeliveryClient({
      'user-agent': 'Roblox/WinInet',
      'sec-fetch-mode': 'cors',
    }).allowed,
    false
  );
});

test('inspectDeliveryClient allows genuine Roblox / Executor HTTP clients', () => {
  assert.equal(
    inspectDeliveryClient({ 'user-agent': 'Roblox/WinInet', accept: '*/*' }).allowed,
    true
  );
  assert.equal(
    inspectDeliveryClient({ 'user-agent': 'WaveExecutor/2.0', accept: '*/*' }).allowed,
    true
  );
  assert.equal(
    inspectDeliveryClient({ 'user-agent': 'Delta-Android/1.0' }).allowed,
    true
  );
});

test('normalizeClientIp strips IPv4-mapped IPv6 prefix cleanly', () => {
  assert.equal(normalizeClientIp('::ffff:203.0.113.10'), '203.0.113.10');
  assert.equal(normalizeClientIp('203.0.113.10'), '203.0.113.10');
});

test('delivery tickets are single-use, script-bound, UA-family-bound, tolerate dual-stack IP switches, and expire after 25s', () => {
  const t0 = 2_000_000;
  const ticket = createDeliveryTicket(
    'a1b2c3d4',
    'blox-fruits',
    '203.0.113.10',
    t0,
    'Delta-Android/2.0'
  );
  assert.ok(ticket.token.includes('.'));
  assert.ok(ticket.challenge.length >= 16);
  assert.ok(ticket.mul >= 31 && ticket.add >= 7);

  // Wrong executor family UA is rejected
  const wrongUa = verifyAndConsumeDeliveryTicket(
    ticket.token,
    'a1b2c3d4',
    '203.0.113.10',
    t0 + 1000,
    'WaveExecutor/2.0'
  );
  assert.equal(wrongUa.valid, false);

  // Wrong rawId is rejected
  const wrongScript = verifyAndConsumeDeliveryTicket(
    ticket.token,
    'deadbeef',
    '203.0.113.10',
    t0 + 1000,
    'Delta-Android/2.0'
  );
  assert.equal(wrongScript.valid, false);

  // Dual-stack IPv4/IPv6 or CGNAT switch with matching UA family & script SUCCEEDS (no false positive!)
  const ok = verifyAndConsumeDeliveryTicket(
    ticket.token,
    'a1b2c3d4',
    '2001:db8::42',
    t0 + 2000,
    'Delta-Android/2.0'
  );
  assert.equal(ok.valid, true);
  assert.equal(ok.ipChanged, true);
  assert.equal(ok.payload?.slug, 'blox-fruits');
  assert.equal(ok.payload?.challenge, ticket.challenge);
  assert.equal(ok.payload?.mul, ticket.mul);
  assert.equal(ok.payload?.add, ticket.add);

  // Replay of the exact same ticket is immediately blocked!
  const replay = verifyAndConsumeDeliveryTicket(
    ticket.token,
    'a1b2c3d4',
    '203.0.113.10',
    t0 + 3000,
    'Delta-Android/2.0'
  );
  assert.equal(replay.valid, false);

  // Expired ticket (>45s) is rejected
  const expiredTicket = createDeliveryTicket(
    'a1b2c3d4',
    'blox-fruits',
    '203.0.113.10',
    t0,
    'Roblox/WinInet'
  );
  const expired = verifyAndConsumeDeliveryTicket(
    expiredTicket.token,
    'a1b2c3d4',
    '203.0.113.10',
    t0 + 46_000,
    'Roblox/WinInet'
  );
  assert.equal(expired.valid, false);
});

test('invalidateDeliveryTicket permanently burns a ticket when tamper is reported', () => {
  const t0 = 3_000_000;
  const ticket = createDeliveryTicket(
    'a1b2c3d4',
    'blox-fruits',
    '203.0.113.44',
    t0,
    'Roblox/WinInet'
  );
  invalidateDeliveryTicket(ticket.token, t0 + 500);

  const attempt = verifyAndConsumeDeliveryTicket(
    ticket.token,
    'a1b2c3d4',
    '203.0.113.44',
    t0 + 1000,
    'Roblox/WinInet'
  );
  assert.equal(attempt.valid, false);
});

test('resolveHardwareIdentity combines executor HWID headers and Roblox ClientId securely', () => {
  assert.equal(resolveHardwareIdentity({}, ''), null);
  assert.equal(resolveHardwareIdentity({}, 'short'), null);

  const idA = resolveHardwareIdentity(
    { 'wave-fingerprint': 'WAVE-DEVICE-99887766' },
    '4f2b8a9c-1234-4a5b-8c9d-abcdef123456'
  );
  const idASame = resolveHardwareIdentity(
    { 'wave-fingerprint': 'WAVE-DEVICE-99887766' },
    '4f2b8a9c-1234-4a5b-8c9d-abcdef123456'
  );
  const idB = resolveHardwareIdentity(
    { 'wave-fingerprint': 'WAVE-OTHER-11223344' },
    '4f2b8a9c-1234-4a5b-8c9d-abcdef123456'
  );

  assert.ok(idA && idASame && idB);
  assert.equal(idA.hwidHash, idASame.hwidHash);
  assert.notEqual(idA.hwidHash, idB.hwidHash);
  assert.match(idA.preview, /^HWD-[A-F0-9]{8}$/);
});

test('computeClientProof produces deterministic challenge-response digests and detects tampering', () => {
  const proof1 = computeClientProof('abc123def456', 'client-uuid-9999', '2753915549', 47, 19);
  const proof2 = computeClientProof('abc123def456', 'client-uuid-9999', '2753915549', 47, 19);
  const tamperedPlace = computeClientProof(
    'abc123def456',
    'client-uuid-9999',
    '9999999999',
    47,
    19
  );
  const tamperedHwid = computeClientProof(
    'abc123def456',
    'client-uuid-0000',
    '2753915549',
    47,
    19
  );

  assert.equal(proof1, proof2);
  assert.notEqual(proof1, tamperedPlace);
  assert.notEqual(proof1, tamperedHwid);
});

test('ShieldFirewall auto-bans after 5 strikes and unbans after ban duration expires', () => {
  const fw = new ShieldFirewall(5, 60_000, 120_000);
  const t0 = 5_000_000;
  const ip = '198.51.100.77';

  assert.equal(fw.isBanned(ip, t0).banned, false);
  assert.equal(fw.recordStrike(ip, 2, t0 + 1000).bannedNow, false);
  assert.equal(fw.isBanned(ip, t0 + 1500).banned, false);

  const triggered = fw.recordStrike(ip, 3, t0 + 2000);
  assert.equal(triggered.strikes, 5);
  assert.equal(triggered.bannedNow, true);

  const checkMidBan = fw.isBanned(ip, t0 + 12_000);
  assert.equal(checkMidBan.banned, true);
  assert.ok(checkMidBan.retryAfterSeconds >= 100);

  // Ban lifts after duration
  assert.equal(fw.isBanned(ip, t0 + 130_000).banned, false);
});

test('buildStage1Bootstrapper polymorphically hides Stage-1 endpoints/logic and decodes to full anti-tamper + auto-rejoin bootstrapper', () => {
  const ticket = createDeliveryTicket(
    'a1b2c3d4',
    'blox-fruits',
    '203.0.113.10',
    1_000_000,
    'Roblox/WinInet'
  );
  const inner = buildStage1BootstrapperSource({
    origin: 'https://havenhub.mooo.com',
    rawId: 'a1b2c3d4',
    ticket,
    protectionMode: 'keyed',
  });
  const obfuscated1 = buildStage1Bootstrapper({
    origin: 'https://havenhub.mooo.com',
    rawId: 'a1b2c3d4',
    ticket,
    protectionMode: 'keyed',
  });
  const obfuscated2 = buildStage1Bootstrapper({
    origin: 'https://havenhub.mooo.com',
    rawId: 'a1b2c3d4',
    ticket,
    protectionMode: 'keyed',
  });

  // Printing Stage-1 via print(game:HttpGet(...)) must reveal ZERO readable endpoints, tickets, or services!
  assert.notEqual(obfuscated1, obfuscated2);
  assert.equal(obfuscated1.includes('/v1/payload/'), false);
  assert.equal(obfuscated1.includes('/v1/tamper/'), false);
  assert.equal(obfuscated1.includes('RbxAnalyticsService'), false);
  assert.equal(obfuscated1.includes(ticket.challenge), false);
  assert.equal(obfuscated1.includes(ticket.token), false);
  // Outer wrapper itself still enforces loadstring anti-tamper before decoding
  assert.ok(obfuscated1.includes('return 7391*13+47'));
  assert.ok(obfuscated1.includes('96130'));

  // Inner bootstrapper enforces auto-rejoin waits, custom key (>=3 chars), loadstring anti-tamper, and Arabic kick
  assert.ok(inner.includes('/v1/payload/a1b2c3d4?t='));
  assert.ok(inner.includes('/v1/tamper/a1b2c3d4?t='));
  assert.ok(inner.includes('game:IsLoaded()'));
  assert.ok(inner.includes('_plr.LocalPlayer'));
  assert.ok(inner.includes('#_sk>=3'));
  assert.ok(inner.includes('type(game)~="userdata"'));
  assert.ok(inner.includes('iscclosure'));
  assert.ok(inner.includes('debug.info,fn,"l"'));
  assert.ok(inner.includes('fn==print'));
  assert.ok(inner.includes('return 7391*13+47'));
  assert.ok(inner.includes('96130'));
  assert.ok(inner.includes(EXTRACTION_KICK_MESSAGE_AR));
  assert.ok(inner.includes('RbxAnalyticsService'));
  assert.ok(inner.includes('script_key'));
  assert.ok(inner.includes(ticket.challenge));

  // Verify exact byte-for-byte polymorphic decode of obfuscated1 matches inner semantics
  const keyMatch = obfuscated1.match(/local _k[a-f0-9]+=\{([0-9,]+)\}/);
  const chunksMatch = obfuscated1.match(/local _x[a-f0-9]+=\{(.*)\}\nlocal _m[a-f0-9]+/);
  const orderMatch = obfuscated1.match(/local _m[a-f0-9]+=\{([0-9,]+)\}/);
  const lcgMatch = obfuscated1.match(/\(\(\(_n[a-f0-9]+%256\)\*(\d+)\)\+(\d+)\)%256/);
  assert.ok(keyMatch && chunksMatch && orderMatch && lcgMatch);

  const keyArr = keyMatch[1].split(',').map(Number);
  const orderArr = orderMatch[1].split(',').map(Number);
  const step = Number(lcgMatch[1]);
  const salt = Number(lcgMatch[2]);
  const chunkStrings: string[] = [];
  const strRegex = /"([A-Za-z0-9+/=]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = strRegex.exec(chunksMatch[1])) !== null) {
    chunkStrings.push(m[1]);
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const lut = new Map<number, number>();
  for (let i = 0; i < 64; i++) lut.set(alphabet.charCodeAt(i), i);
  const decodedBytes: number[] = [];
  let idx = 0;
  for (const oneBasedPos of orderArr) {
    const s = chunkStrings[oneBasedPos - 1];
    for (let i = 0; i < s.length; i += 4) {
      const a = lut.get(s.charCodeAt(i)) ?? 0;
      const b = lut.get(s.charCodeAt(i + 1)) ?? 0;
      const c3 = s.charCodeAt(i + 2);
      const c4 = s.charCodeAt(i + 3);
      const v = a * 262144 + b * 4096 + (lut.get(c3) ?? 0) * 64 + (lut.get(c4) ?? 0);
      const m1 = (keyArr[idx % keyArr.length] + ((((idx % 256) * step) + salt) % 256)) % 256;
      idx++;
      decodedBytes.push((Math.floor(v / 65536) % 256) ^ m1);
      if (c3 !== 61) {
        const m2 = (keyArr[idx % keyArr.length] + ((((idx % 256) * step) + salt) % 256)) % 256;
        idx++;
        decodedBytes.push((Math.floor(v / 256) % 256) ^ m2);
      }
      if (c4 !== 61) {
        const m3 = (keyArr[idx % keyArr.length] + ((((idx % 256) * step) + salt) % 256)) % 256;
        idx++;
        decodedBytes.push((v % 256) ^ m3);
      }
    }
  }
  const decodedStage1 = Buffer.from(decodedBytes).toString('utf8');
  assert.ok(decodedStage1.includes('/v1/payload/a1b2c3d4?t='));
  assert.ok(decodedStage1.includes('game:IsLoaded()'));
  assert.ok(decodedStage1.includes(ticket.challenge));
});

test('encodeLuaPayload hides plaintext, randomizes identifiers, wipes memory tables, and decrypts accurately', () => {
  const secretSource =
    'local SECRET_TOKEN = "TOP_SECRET_ALGORITHM_998877"\n' +
    'local function runHaven()\n' +
    '  for i = 1, 10 do print(SECRET_TOKEN, i) end\n' +
    'end\n' +
    'runHaven()';

  const out1 = encodeLuaPayload(secretSource);
  const out2 = encodeLuaPayload(secretSource);

  assert.equal(out1.includes('TOP_SECRET_ALGORITHM_998877'), false);
  assert.equal(out1.includes('SECRET_TOKEN'), false);
  assert.notEqual(out1, out2);
  assert.ok(out1.includes('if type(game)~="userdata" then return end'));
  assert.ok(out1.includes('table.clear'));

  // Extract randomized polymorphic variables and verify exact roundtrip decryption
  const keyMatch = out1.match(/local _k[a-f0-9]+=\{([0-9,]+)\}/);
  const chunksMatch = out1.match(/local _c[a-f0-9]+=\{(.*)\}\nlocal _m[a-f0-9]+/);
  const orderMatch = out1.match(/local _m[a-f0-9]+=\{([0-9,]+)\}/);
  const lcgMatch = out1.match(/\(\(_n[a-f0-9]+\*(\d+)\)\+(\d+)\)%256/);

  assert.ok(keyMatch && chunksMatch && orderMatch && lcgMatch);

  const keyArr = keyMatch[1].split(',').map(Number);
  const orderArr = orderMatch[1].split(',').map(Number);
  const step = Number(lcgMatch[1]);
  const salt = Number(lcgMatch[2]);

  const chunkRegex = /\{([0-9,]*)\}/g;
  const shuffledChunks: number[][] = [];
  let m: RegExpExecArray | null;
  while ((m = chunkRegex.exec(chunksMatch[1])) !== null) {
    shuffledChunks.push(m[1] ? m[1].split(',').map(Number) : []);
  }

  const decoded: number[] = [];
  let idx = 0;
  for (const oneBasedPos of orderArr) {
    const blk = shuffledChunks[oneBasedPos - 1];
    for (const byte of blk) {
      const mask = (keyArr[idx % keyArr.length] + ((idx * step + salt) & 255)) & 255;
      decoded.push(byte ^ mask);
      idx++;
    }
  }

  assert.equal(Buffer.from(decoded).toString('utf8'), secretSource);
});

test('generateAccessKey produces valid HV-XXXX-XXXX-XXXX keys', () => {
  const k1 = generateAccessKey();
  const k2 = generateAccessKey();
  assert.equal(validateScriptKeyFormat(k1), true);
  assert.equal(validateScriptKeyFormat(k2), true);
  assert.notEqual(k1, k2);
});

test('escapeLuaString and buildStage1BootstrapperSource neutralize Lua string injection', () => {
  assert.equal(escapeLuaString('bad"\\payload\nwarn(1)'), 'bad\\"\\\\payload warn(1)');

  const ticket = createDeliveryTicket(
    'a1b2c3d4',
    'blox-fruits',
    '203.0.113.10',
    1_000_000,
    'Roblox/WinInet'
  );
  const lua = buildStage1BootstrapperSource({
    origin: 'https://evil.com/x"; loadstring("pwn")() --',
    rawId: 'a1b2c3d4',
    ticket,
    protectionMode: 'shield',
  });
  assert.equal(lua.includes('loadstring("pwn")'), false);
  assert.ok(lua.includes('https://evil.com/v1/payload/a1b2c3d4?t='));
  assert.ok(lua.includes(', true)'));
});

test('createSessionHeartbeatToken and verifySessionHeartbeatToken validate signature, sessionId, keyless mode, rawId binding, and expiry', () => {
  const t0 = 8_000_000;
  const tok = createSessionHeartbeatToken(
    'ses_112233445566',
    'scr_112233445566',
    'a1b2c3d4',
    'key_aabbccddeeff',
    'hwidhash_123456',
    '987654321',
    t0
  );

  const ok = verifySessionHeartbeatToken(tok, 'a1b2c3d4', t0 + 10_000);
  assert.equal(ok.valid, true);
  assert.equal(ok.payload?.sessionId, 'ses_112233445566');
  assert.equal(ok.payload?.keyId, 'key_aabbccddeeff');
  assert.equal(ok.payload?.scriptId, 'scr_112233445566');
  assert.equal(ok.payload?.robloxUserId, '987654321');

  const keylessTok = createSessionHeartbeatToken(
    'ses_aabbccddeeff',
    'scr_112233445566',
    'a1b2c3d4',
    null,
    'hwidhash_123456',
    '123456789',
    t0
  );
  const keylessOk = verifySessionHeartbeatToken(keylessTok, 'a1b2c3d4', t0 + 5_000);
  assert.equal(keylessOk.valid, true);
  assert.equal(keylessOk.payload?.keyId, null);
  assert.equal(keylessOk.payload?.robloxUserId, '123456789');

  assert.equal(verifySessionHeartbeatToken(tok, 'deadbeef', t0 + 10_000).valid, false);
  assert.equal(verifySessionHeartbeatToken(`${tok}x`, 'a1b2c3d4', t0 + 10_000).valid, false);
  assert.equal(
    verifySessionHeartbeatToken(tok, 'a1b2c3d4', t0 + 13 * 60 * 60 * 1000).valid,
    false
  );
});

test('encodeLuaPayload embeds instant long-polling kill-switch, auto-rejoin queue_on_teleport tracking, and live anti-extraction watchdog', () => {
  const tok = createSessionHeartbeatToken(
    'ses_112233445566',
    'scr_112233445566',
    'a1b2c3d4',
    null,
    'hwidhash_123456',
    '123456789'
  );
  const out = encodeLuaPayload('print("hello")', {
    origin: 'https://havenhub.mooo.com',
    rawId: 'a1b2c3d4',
    sessionToken: tok,
  });

  assert.ok(out.includes('/v1/heartbeat/a1b2c3d4?s='));
  assert.ok(out.includes('&lp=1'));
  assert.ok(out.includes('&rejoin=1'));
  assert.ok(out.includes('queue_on_teleport'));
  assert.ok(out.includes('queueonteleport'));
  assert.ok(out.includes('syn.queue_on_teleport'));
  assert.ok(out.includes('fluxus.queue_on_teleport'));
  assert.ok(out.includes('/v1/tamper/a1b2c3d4?s='));
  assert.ok(out.includes('hbRes:sub(1,7)=="REVOKED"'));
  assert.ok(out.includes('hbRes:sub(1,4)=="KICK"'));
  assert.ok(out.includes('LIVE_LOADSTRING_TAMPER'));
  assert.ok(out.includes(EXTRACTION_KICK_MESSAGE_AR));
  assert.ok(out.includes(':Kick('));
  assert.equal(out.includes('print("hello")'), false);
});

test('Stage1DumpTracker detects unredeemed Stage-1 print/dump fetches without flagging normal executions', () => {
  const tracker = new Stage1DumpTracker();
  const t0 = 5_000_000;

  // Legitimate user: Stage 1 issued, then immediately resolved on Stage 2
  const normal = tracker.track(
    {
      nonce: 'n_normal',
      rawId: 'a1b2c3d4',
      slug: 'mm2',
      scriptId: 'scr_1',
      scriptTitle: 'MM2',
      gameName: 'MM2',
      clientIp: '198.51.100.10',
      executor: 'Delta',
      deviceHash: null,
      devicePreview: 'Unknown',
      issuedAt: t0,
      expiresAt: t0 + 45_000,
    },
    t0
  );
  assert.equal(normal.priorUnredeemedCount, 0);
  assert.equal(tracker.resolve('n_normal'), true);
  assert.equal(tracker.collectExpired(t0 + 50_000).length, 0);

  // Dumper running print(game:HttpGet(...)) twice without executing Stage 1
  const dump1 = tracker.track(
    {
      nonce: 'n_dump1',
      rawId: 'a1b2c3d4',
      slug: 'mm2',
      scriptId: 'scr_1',
      scriptTitle: 'MM2',
      gameName: 'MM2',
      clientIp: '198.51.100.99',
      executor: 'Wave',
      deviceHash: 'hwid_dumper',
      devicePreview: 'HWD-12345678',
      issuedAt: t0,
      expiresAt: t0 + 45_000,
    },
    t0
  );
  assert.equal(dump1.priorUnredeemedCount, 0);

  const dump2 = tracker.track(
    {
      nonce: 'n_dump2',
      rawId: 'a1b2c3d4',
      slug: 'mm2',
      scriptId: 'scr_1',
      scriptTitle: 'MM2',
      gameName: 'MM2',
      clientIp: '198.51.100.99',
      executor: 'Wave',
      deviceHash: 'hwid_dumper',
      devicePreview: 'HWD-12345678',
      issuedAt: t0 + 4_000,
      expiresAt: t0 + 49_000,
    },
    t0 + 4_000
  );
  assert.equal(dump2.priorUnredeemedCount, 1);

  const expired = tracker.collectExpired(t0 + 50_000);
  assert.equal(expired.length, 2);
  assert.equal(tracker.size(), 0);
});

test('extractExecutorLabel and resolveExecutorName identify real Roblox executors from client report, headers, and UA', () => {
  assert.equal(extractExecutorLabel('Delta-Android/2.0'), 'Delta');
  assert.equal(extractExecutorLabel('WaveExecutor/1.5'), 'Wave');
  assert.equal(extractExecutorLabel('Solara/3.0'), 'Solara');
  assert.equal(extractExecutorLabel('Roblox/WinInet'), 'Roblox Executor');
  assert.equal(extractExecutorLabel(undefined), 'Roblox Executor');

  // Client identifyexecutor() report takes highest priority even when UA is generic Roblox/WinInet
  assert.equal(
    resolveExecutorName('Delta', { 'user-agent': 'Roblox/WinInet' }),
    'Delta'
  );
  assert.equal(
    resolveExecutorName('Xeno 1.2', { 'user-agent': 'Roblox/WinInet' }),
    'Xeno 1.2'
  );
  // Fingerprint header fallback when &ex= is absent
  assert.equal(
    resolveExecutorName('', {
      'user-agent': 'Roblox/WinInet',
      'wave-fingerprint': 'WAVE-1234',
    }),
    'Wave'
  );
  assert.equal(
    resolveExecutorName('', {
      'user-agent': 'Roblox/WinInet',
      'delta-fingerprint': 'DELTA-9999',
    }),
    'Delta'
  );
  // Ignores generic placeholder &ex= and falls back to UA
  assert.equal(
    resolveExecutorName('Roblox Executor', { 'user-agent': 'Solara/3.1' }),
    'Solara'
  );
});

test('Stage-1 detects executor via identifyexecutor() and Stage-2 handles NOTIFY frames in-game without kicking', () => {
  const ticket = createDeliveryTicket(
    'a1b2c3d4',
    'mm2',
    '203.0.113.10',
    1_000_000,
    'Roblox/WinInet'
  );
  const stage1 = buildStage1BootstrapperSource({
    origin: 'https://havenhub.mooo.com',
    rawId: 'a1b2c3d4',
    ticket,
    protectionMode: 'shield',
  });
  assert.ok(stage1.includes('identifyexecutor'));
  assert.ok(stage1.includes('getexecutorname'));
  assert.ok(stage1.includes('&ex='));

  const tok = createSessionHeartbeatToken(
    'ses_112233445566',
    'scr_112233445566',
    'a1b2c3d4',
    null,
    'hwidhash_123456',
    '123456789'
  );
  const stage2 = encodeLuaPayload('print("ok")', {
    origin: 'https://havenhub.mooo.com',
    rawId: 'a1b2c3d4',
    sessionToken: tok,
  });
  assert.ok(stage2.includes('hbRes:sub(1,7)=="NOTIFY:"'));
  assert.ok(stage2.includes('SendNotification'));
  assert.ok(stage2.includes('_HavenNoticeGui'));
  assert.ok(stage2.includes('&ex='));
});

test('encodeLuaPayload handles large multi-megabyte scripts with compact Base64 shuffled chunks and exact byte-for-byte decryption', () => {
  // Construct a realistic >200KB Lua script with odd byte length & UTF-8 Arabic characters
  const block =
    '-- Haven hub large script block مرحبا\nlocal t = { name = "Sheriff", desc = "Silent aim & tools" }\n';
  const largeSource = block.repeat(2500) + '-- END_MARKER_9451505!';
  assert.ok(Buffer.byteLength(largeSource, 'utf8') > 200_000);

  const out1 = encodeLuaPayload(largeSource);
  const out2 = encodeLuaPayload(largeSource);

  assert.equal(out1.includes('END_MARKER_9451505'), false);
  assert.notEqual(out1, out2);
  // Compact Base64 expansion should stay under ~1.45x original size (vs ~3.6x with byte arrays)
  assert.ok(out1.length < Buffer.byteLength(largeSource, 'utf8') * 1.5);
  assert.ok(out1.includes('local _origUnpack=table.unpack or unpack'));
  assert.ok(out1.includes('table.clear'));

  // Parse emitted Lua Base64 chunks & key and simulate the exact Lua decoder byte-for-byte
  const keyMatch = out1.match(/local _k[a-f0-9]+=\{([0-9,]+)\}/);
  const chunksMatch = out1.match(/local _c[a-f0-9]+=\{(.*)\}\nlocal _m[a-f0-9]+/);
  const orderMatch = out1.match(/local _m[a-f0-9]+=\{([0-9,]+)\}/);
  const lcgMatch = out1.match(/\(\(\(_n[a-f0-9]+%256\)\*(\d+)\)\+(\d+)\)%256/);

  assert.ok(keyMatch && chunksMatch && orderMatch && lcgMatch);

  const keyArr = keyMatch[1].split(',').map(Number);
  const orderArr = orderMatch[1].split(',').map(Number);
  const step = Number(lcgMatch[1]);
  const salt = Number(lcgMatch[2]);

  const chunkStrings: string[] = [];
  const strRegex = /"([A-Za-z0-9+/=]+)"/g;
  let m: RegExpExecArray | null;
  while ((m = strRegex.exec(chunksMatch[1])) !== null) {
    chunkStrings.push(m[1]);
  }
  assert.ok(chunkStrings.length >= 3);

  // Build exact same 64-char lookup table and simulate the Lua while-loop byte-for-byte
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const lut = new Map<number, number>();
  for (let i = 0; i < 64; i++) lut.set(alphabet.charCodeAt(i), i);

  const decodedBytes: number[] = [];
  let idx = 0;
  for (const oneBasedPos of orderArr) {
    const s = chunkStrings[oneBasedPos - 1];
    for (let i = 0; i < s.length; i += 4) {
      const a = lut.get(s.charCodeAt(i)) ?? 0;
      const b = lut.get(s.charCodeAt(i + 1)) ?? 0;
      const c3 = s.charCodeAt(i + 2);
      const c4 = s.charCodeAt(i + 3);
      const c = lut.get(c3) ?? 0;
      const d = lut.get(c4) ?? 0;
      const v = a * 262144 + b * 4096 + c * 64 + d;

      const m1 = (keyArr[idx % keyArr.length] + ((((idx % 256) * step) + salt) % 256)) % 256;
      idx++;
      decodedBytes.push((Math.floor(v / 65536) % 256) ^ m1);

      if (c3 !== 61) {
        const m2 = (keyArr[idx % keyArr.length] + ((((idx % 256) * step) + salt) % 256)) % 256;
        idx++;
        decodedBytes.push((Math.floor(v / 256) % 256) ^ m2);
      }
      if (c4 !== 61) {
        const m3 = (keyArr[idx % keyArr.length] + ((((idx % 256) * step) + salt) % 256)) % 256;
        idx++;
        decodedBytes.push((v % 256) ^ m3);
      }
    }
  }

  assert.equal(Buffer.from(decodedBytes).toString('utf8'), largeSource);

  // Also benchmark a 10MB script (matching user's 9.45MB file) to verify fast encoding & compact size
  const tenMbSource = 'local x = 1234567890 -- padding line\n'.repeat(275_000);
  const t0 = Date.now();
  const encodedTenMb = encodeLuaPayload(tenMbSource);
  const elapsedMs = Date.now() - t0;
  assert.ok(Buffer.byteLength(tenMbSource, 'utf8') > 9_500_000);
  assert.ok(encodedTenMb.length < 14_500_000);
  assert.ok(elapsedMs < 3000, `10MB encoding took too long: ${elapsedMs}ms`);
});

